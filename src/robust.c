/* A guest's registered robust-list addresses live in its own address space.
 * fork copies the table, exec clears it. The supervisor inspects the exiting
 * thread only at the kernel's exit stop, before joiners and waiters proceed. */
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
#define ROBUST_LIST_LIMIT 2048
static struct registration registered[REGISTRATIONS];

int robust_read(long tid, uintptr_t remote, void *local, size_t bytes) {
    struct vec { uintptr_t address; size_t length; };
    struct vec here={(uintptr_t)local,bytes}, there={remote,bytes};
    return sys6(NR_process_vm_readv,tid,(long)&here,1,(long)&there,1,0)==(long)bytes;
}

/* The procfs inode remains tied to the struct pid, including while the
 * thread is exit-stopped. Never accept a registration by numerical TID alone.
 * Use the identical proc path in the guest and supervisor. */
static long read_task_cookie(long tid, uint64_t *out) {
    char path[40]="/proc/";
    format_unsigned(path+6,(unsigned long)tid);
    struct kstat st;
    long r=sys(NR_newfstatat,AT_FDCWD,path,&st,0);
    if (r<0) return r;
    *out=st.ino;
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
                return 0;
            }
        }
        if (!set) return copy_results(0,args);
    }
    return -ENOMEM;
}

static void recover_node(long tid, uintptr_t node, intptr_t offset) {
    if (!node || (node&1)) return; /* priority-inheritance futex */
    uintptr_t word;
    if (offset>=0) {
        if (__builtin_add_overflow(node,(uintptr_t)offset,&word)) return;
    } else {
        if (__builtin_sub_overflow(node,(uintptr_t)0-(uintptr_t)offset,&word)) return;
    }
    if (!(word&3)) managed_owner_died(tid,node,word);
}

void robust_supervisor_exit(long tid) {
    uint64_t cookie;
    if (read_task_cookie(tid,&cookie)<0 || !cookie) return;
    struct registration snapshot[REGISTRATIONS];
    if (!robust_read(tid,(uintptr_t)registered,snapshot,sizeof(snapshot))) return;
    uintptr_t address=0;
    for (unsigned i=0;i<REGISTRATIONS;i++) {
        if (snapshot[i].tid==tid && snapshot[i].cookie==cookie) {
            address=snapshot[i].head;
            break;
        }
    }
    struct list_head head;
    if (!address || !robust_read(tid,address,&head,sizeof(head))) return;
    uintptr_t entry=head.first;
    for (unsigned n=0;n<ROBUST_LIST_LIMIT;n++) {
        uintptr_t node=entry&~(uintptr_t)1, next;
        if (!node || node==address || !robust_read(tid,node,&next,sizeof(next))) break;
        if (node!=(head.pending&~(uintptr_t)1)) recover_node(tid,entry,head.offset);
        if (next==entry) break;
        entry=next;
    }
    recover_node(tid,head.pending,head.offset);
}
