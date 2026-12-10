/* A guest's registered robust-list addresses live in its own address space.
 * fork copies the table, exec clears it. Every mode answers set_robust_list/get_robust_list from it
 * (Android's app policy traps both calls, so the kernel never keeps a guest's list); in a process
 * with shared views the registrations are also published to the supervisor (managed-maps.c), which
 * recovers them after the thread is gone -- that part is --robust's alone. */
#include "burrow.h"

struct list_head {
    uintptr_t first;
    intptr_t offset;
    uintptr_t pending;
};
struct registration {
    long tid;
    uint64_t cookie;
    uintptr_t head;
};
#define REGISTRATIONS 256
static struct registration registered[REGISTRATIONS];

int robust_read(long tid, uintptr_t remote, void *local, size_t bytes) {
    struct vec { uintptr_t address; size_t length; };
    struct vec here={(uintptr_t)local,bytes}, there={remote,bytes};
    return sys6(NR_process_vm_readv,tid,(long)&here,1,(long)&there,1,0)==(long)bytes;
}

/* Never accept a registration by numerical TID alone: a recycled tid has
 * another start time (/proc/<tid>/stat field 22, in ticks since boot). Not the
 * procfs inode: once its dentry is reclaimed (memory pressure) a live thread
 * gets a new one, and get_robust_list() said NULL to Steam's self-check. */
static long read_task_cookie(long tid, uint64_t *out) {
    char path[40]="/proc/", buf[512];
    memcpy(format_unsigned(path+6,(unsigned long)tid),"/stat",6);
    long fd=sys(NR_openat,AT_FDCWD,path,O_RDONLY|O_CLOEXEC,0);
    if (fd<0) return fd;
    long n=sys(NR_read,fd,buf,sizeof(buf)-1,0);
    sys(NR_close,fd,0,0,0);
    if (n<=0) return -ESRCH;
    buf[n]=0;
    long at=n;
    while (at>0 && buf[at-1]!=')') at--; /* comm may hold anything, ")" included */
    const char *p=buf+at;
    for (int field=2;field<22 && *p;p++) if (*p==' ') field++;
    if (!*p) return -ESRCH;
    *out=parse_unsigned(&p)+1;
    return 0;
}

/* Use read(2) as copy_to_user so bad result pointers return EFAULT without
 * dereferencing guest addresses in the signal handler. Writes fit PIPE_BUF. */
static long copy_results(uintptr_t head, const uint64_t *args) {
    int fds[2];
    long r=sys(59 /* pipe2 */,fds,O_CLOEXEC,0,0);
    if (r<0) return r;
    uintptr_t values[]={sizeof(struct list_head), head};
    r=sys(NR_write,fds[1],values,sizeof(values),0);
    if (r==(long)sizeof(values)) {
        r=sys(NR_read,fds[0],args[2],sizeof(uintptr_t),0);
        if (r==(long)sizeof(uintptr_t)) r=sys(NR_read,fds[0],args[1],sizeof(uintptr_t),0);
        if (r==(long)sizeof(uintptr_t)) r=0;
        else if (r>=0) r=-EFAULT;
    } else if (r>=0) r=-EFAULT;
    sys(NR_close,fds[0],0,0,0);
    sys(NR_close,fds[1],0,0,0);
    return r;
}

long robust_registration(long nr,const uint64_t *args) {
    long tid=sys(NR_gettid,0,0,0,0);
    int set=nr==NR_set_robust_list;
    if (set && args[1]!=sizeof(struct list_head)) return -EINVAL;
    if (!set && args[0] && (long)args[0]!=tid) return -EPERM;
    uint64_t cookie;
    if (read_task_cookie(tid,&cookie)<0 || !cookie) return -ESRCH;
    for (unsigned pass=0;pass<2;pass++) {
        for (unsigned n=0;n<REGISTRATIONS;n++) {
            struct registration *slot=&registered[((unsigned long)tid+n)%REGISTRATIONS];
            long owner=__atomic_load_n(&slot->tid,__ATOMIC_ACQUIRE);
            if (owner==tid) {
                if (set) {
                    __atomic_store_n(&slot->head,args[0],__ATOMIC_RELAXED);
                    __atomic_store_n(&slot->cookie,cookie,__ATOMIC_RELEASE);
                    managed_thread(tid,args[0]);
                    return 0;
                }
                uintptr_t value=__atomic_load_n(&slot->cookie,__ATOMIC_ACQUIRE)==cookie ?
                    __atomic_load_n(&slot->head,__ATOMIC_ACQUIRE) : 0;
                return copy_results(value,args);
            }
            if (!set || !pass) continue;
            uint64_t occupant;
            if (owner<0 || (owner && read_task_cookie(owner,&occupant)!=-ENOENT)) continue;
            if (__atomic_compare_exchange_n(&slot->tid,&owner,-1,0,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED)) {
                slot->cookie=cookie;
                slot->head=args[0];
                __atomic_store_n(&slot->tid,tid,__ATOMIC_RELEASE);
                managed_thread(tid,args[0]);
                return 0;
            }
        }
        if (!set) return copy_results(0,args);
    }
    return -ENOMEM;
}

/* The live threads of process @pid that registered: fork copied the others. */
void robust_publish(long pid) {
    for (unsigned n=0;n<REGISTRATIONS;n++) {
        long tid=__atomic_load_n(&registered[n].tid,__ATOMIC_ACQUIRE);
        uintptr_t head=__atomic_load_n(&registered[n].head,__ATOMIC_ACQUIRE);
        if (tid>0 && head && sys(NR_tgkill,pid,tid,0,0)==0) managed_publish_thread(pid,tid,head);
    }
}
