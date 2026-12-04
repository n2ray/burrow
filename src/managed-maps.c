/* Experimental guest-side lifetime ledger. An fd number can be recycled;
 * a separate PROT_NONE mapping pins the sealed backing after fd close.
 * In robust mode the independent supervisor retains its own object references,
 * and what it needs once a guest is gone is published in the shared gate page. */
#include "burrow.h"

#define SHARED 1
#define ANON_SHARED (SHARED | MAP_ANONYMOUS)
#define REMAP_FIXED 2
#define MAX_VIEWS 64
#define MAX_LENGTH (1024 * 1024)
struct view {
    uintptr_t base, pin;
    size_t size;
    uint64_t device, inode, generation;
};
static struct view views[MAX_VIEWS];
static uint64_t next_generation;
static unsigned busy, uncertain, allocated;
static unsigned long granule;

static int attach_gate(void);
static int gate_ready;
static void unpublish(uintptr_t base);
void managed_page_size(unsigned long size) {
    granule=size;
    if (cfg.robust) gate_ready=attach_gate();
}

static int overlaps(uintptr_t a,size_t n,uintptr_t b,size_t k) {
    if (!n || !k) return 0;
    return a<=b ? b-a<n : a-b<k;
}

/* Invalidate an entire record even if the guest only changed one page.
 * Do not unmap an alias after invalidation: a competing MAP_FIXED may already
 * have replaced it. Tombstones and retained aliases are bounded per exec. */
static void invalidate(uintptr_t start,size_t size) {
    for (unsigned i=0;i<MAX_VIEWS;i++) {
        struct view *v=&views[i];
        if (!v->generation) continue;
        int pin_hit=overlaps(start,size,v->pin,v->size);
        if (!pin_hit && !overlaps(start,size,v->base,v->size)) continue;
        unpublish(v->base);
        v->generation=0;
    }
}

static long ordinary(long nr,const uint64_t *a) {
    return sys6(nr,a[0],a[1],a[2],a[3],a[4],a[5]);
}

/* The supervisor owns all recovery targets from creation. Each token can be
 * consumed once in the entire process family, even after fork or exec. */
#define TOKEN_FD 956
#define GATE_FD 957
#define ARM64_SOCKETPAIR 199
#define ARM64_RECVMSG 212
#define MSG_DONTWAIT 0x40
struct pool_entry { int fd; uint64_t device, inode; };
static struct pool_entry pool[MAX_VIEWS];
static unsigned pool_count;
struct map_iov { void *base; size_t length; };
struct map_msg {
    void *name; unsigned namelen, pad1;
    struct map_iov *iov; size_t iovlen;
    void *control; size_t controllen;
    unsigned flags, pad2;
};
struct fd_control { size_t length; int level, type, fd, pad; };

static long transfer_fd(int socket, int fd) {
    if (fd<0) {
        struct kstat st;
        if (!cfg.robust_socket_ino || sys(NR_fstat,socket,&st,0,0)<0 ||
            (st.mode&S_IFMT)!=0140000 || st.ino!=cfg.robust_socket_ino) return -1;
    }
    unsigned char byte=1;
    struct map_iov iov={&byte,1};
    struct fd_control control={20,1,1,fd,0};
    struct map_msg msg={0,0,0,&iov,1,&control,sizeof control,0,0};
    if (fd>=0) return sys(NR_sendmsg,socket,&msg,MSG_DONTWAIT|0x4000,0);
    if (sys(ARM64_RECVMSG,socket,&msg,MSG_DONTWAIT|0x40000000,0)!=1) return -1;
    if (msg.controllen < 20 || control.length!=20 ||
        control.level!=1 || control.type!=1 || control.fd<0) return -1;
    return control.fd;
}

void managed_pool_guest(void) {
    while (pool_count) sys(NR_close,pool[--pool_count].fd,0,0,0);
}

/* Dedicated page in Burrow's fixed image; cannot collide with normal app mappings.
 * Shared by every guest and the supervisor: what recovery needs once a guest's
 * memory is gone. A record is free while its pid is 0, being written while ~0.
 * A view record can be freed and claimed again by a guest while the supervisor
 * reads it: its seq changes with every claim. An image is a guest process
 * between execs. */
struct published_thread { uint32_t pid, tid; uint64_t image, head; int64_t offset; };
struct published_view { uint32_t pid, seq; uint64_t image, base, size, inode; };
#define PUBLISHED_THREADS 768
#define PUBLISHED_VIEWS 960
struct gate {
    unsigned wake, pad; /* the supervisor sleeps on it */
    uint64_t images;
    struct published_thread threads[PUBLISHED_THREADS];
    struct published_view views[PUBLISHED_VIEWS];
};
static union { struct gate g; unsigned char bytes[65536]; } gate_page __attribute__((aligned(65536)));
_Static_assert(sizeof(struct gate)<=sizeof gate_page, "gate page");
#define gate gate_page.g
static int attach_gate(void) {
    struct kstat st;
    if (!cfg.robust_gate_ino || sys(NR_fstat,GATE_FD,&st,0,0)<0 ||
        st.ino!=cfg.robust_gate_ino || st.size!=sizeof gate_page) return 0;
    return sys6(NR_mmap,(long)&gate_page,sizeof gate_page,PROT_READ|PROT_WRITE,
                SHARED|MAP_FIXED,GATE_FD,0)==(long)&gate_page;
}

static int gate_init(void) {
    if (sys(NR_fcntl,GATE_FD,1,0,0)!=-EBADF) return 0;
    long fd=sys(279 /* memfd_create */,"burrow-robust-gate",3,0,0);
    if (fd<0) return 0;
    if (fd==GATE_FD || sys(24 /* dup3 */,fd,GATE_FD,0,0)<0) {
        sys(NR_close,fd,0,0,0);
        return 0;
    }
    sys(NR_close,fd,0,0,0);
    struct kstat st;
    if (sys(46 /* ftruncate */,GATE_FD,sizeof gate_page,0,0)<0 ||
        sys(NR_fcntl,GATE_FD,1033 /* F_ADD_SEALS */,7,0)<0 ||
        sys(NR_fstat,GATE_FD,&st,0,0)<0) {
        sys(NR_close,GATE_FD,0,0,0);
        return 0;
    }
    cfg.robust_gate_ino=st.ino;
    gate_ready=attach_gate();
    return gate_ready;
}

/* This image's id, read by the supervisor at the same address in a guest: a
 * thread is dead once that read fails or finds another image (exec). fork keeps
 * it; records are keyed by pid as well, and a child publishes its own. */
static uint64_t image;
static uint32_t published; /* the pid this image's records are published as */

void managed_poke(void) { __atomic_add_fetch(&gate.wake,1,__ATOMIC_RELEASE); }
static void wake_supervisor(void) {
    managed_poke();
    sys(98 /* futex */,&gate.wake,1 /* WAKE */,1,0);
}

static void publish_view(uint32_t pid,const struct view *v) {
    for (unsigned i=0;i<PUBLISHED_VIEWS;i++) {
        struct published_view *p=&gate.views[i];
        uint32_t expected=0;
        if (!__atomic_compare_exchange_n(&p->pid,&expected,~0u,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)) continue;
        __atomic_store_n(&p->seq,p->seq+1,__ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE); /* the new seq before the new fields */
        __atomic_store_n(&p->image,image,__ATOMIC_RELAXED);
        __atomic_store_n(&p->base,v->base,__ATOMIC_RELAXED);
        __atomic_store_n(&p->size,v->size,__ATOMIC_RELAXED);
        __atomic_store_n(&p->inode,v->inode,__ATOMIC_RELAXED);
        __atomic_store_n(&p->pid,pid,__ATOMIC_RELEASE);
        return;
    }
}

/* A consistent copy of view record @i, if it is published. */
static int view_record(unsigned i,struct published_view *out) {
    struct published_view *p=&gate.views[i];
    uint32_t pid=__atomic_load_n(&p->pid,__ATOMIC_ACQUIRE), seq=__atomic_load_n(&p->seq,__ATOMIC_ACQUIRE);
    if (!pid || pid==~0u) return 0;
    out->image=__atomic_load_n(&p->image,__ATOMIC_RELAXED);
    out->base=__atomic_load_n(&p->base,__ATOMIC_RELAXED);
    out->size=__atomic_load_n(&p->size,__ATOMIC_RELAXED);
    out->inode=__atomic_load_n(&p->inode,__ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    out->pid=pid; out->seq=seq;
    return __atomic_load_n(&p->seq,__ATOMIC_RELAXED)==seq && __atomic_load_n(&p->pid,__ATOMIC_RELAXED)==pid;
}

/* @base 0: all of this image's views (tracking abandoned). */
static void unpublish(uintptr_t base) {
    if (!gate_ready || !published || published!=(uint32_t)sys(NR_getpid,0,0,0,0)) return;
    for (unsigned i=0;i<PUBLISHED_VIEWS;i++) {
        struct published_view *p=&gate.views[i];
        if (__atomic_load_n(&p->pid,__ATOMIC_ACQUIRE)==published && p->image==image && (!base || p->base==base))
            __atomic_store_n(&p->pid,0,__ATOMIC_RELEASE);
    }
}

static void abandon(void) {
    __atomic_store_n(&uncertain,1,__ATOMIC_RELEASE);
    unpublish(0);
}

void managed_publish_thread(long pid,long tid,uintptr_t head) {
    int64_t offset;
    if (!robust_read(tid,head+sizeof(uintptr_t),&offset,sizeof offset)) return;
    for (unsigned i=0;i<PUBLISHED_THREADS;i++) {
        struct published_thread *t=&gate.threads[i];
        if (__atomic_load_n(&t->pid,__ATOMIC_ACQUIRE)==(uint32_t)pid && t->tid==(uint32_t)tid && t->image==image) {
            t->head=head; t->offset=offset; /* this thread again, alive: the supervisor leaves it alone */
            return;
        }
    }
    for (unsigned i=0;i<PUBLISHED_THREADS;i++) {
        struct published_thread *t=&gate.threads[i];
        uint32_t expected=0;
        if (!__atomic_compare_exchange_n(&t->pid,&expected,~0u,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)) continue;
        t->tid=(uint32_t)tid; t->image=image; t->head=head; t->offset=offset;
        __atomic_store_n(&t->pid,(uint32_t)pid,__ATOMIC_RELEASE);
        return;
    }
}

/* Once per process image with views (a fork child too): its views, and the
 * threads that registered before it had any. */
static void publish_process(uint32_t pid) {
    if (!image) image=__atomic_add_fetch(&gate.images,1,__ATOMIC_RELAXED);
    published=pid;
    for (unsigned i=0;i<allocated;i++) if (views[i].generation) publish_view(pid,&views[i]);
    robust_publish(pid);
    wake_supervisor();
}

/* set_robust_list() of @tid, in a process that may share robust futexes. */
void managed_thread(long tid,uintptr_t head) {
    if (!gate_ready || !__atomic_load_n(&allocated,__ATOMIC_ACQUIRE) || __atomic_load_n(&uncertain,__ATOMIC_ACQUIRE)) return;
    uint32_t pid=(uint32_t)sys(NR_getpid,0,0,0,0);
    if (published!=pid) publish_process(pid);
    else managed_publish_thread(pid,tid,head);
}

int managed_pool_init(void) {
    int ends[2];
    if (sys(NR_fcntl,TOKEN_FD,1 /* F_GETFD */,0,0)!=-EBADF ||
        sys(ARM64_SOCKETPAIR,AF_UNIX,2 /* SOCK_DGRAM */|O_CLOEXEC,0,ends)<0)
        return -1;
    if (ends[0]==TOKEN_FD || ends[1]==TOKEN_FD ||
        sys(24 /* dup3 */,ends[1],TOKEN_FD,0,0)<0) {
        sys(NR_close,ends[0],0,0,0); sys(NR_close,ends[1],0,0,0);
        return -1;
    }
    sys(NR_close,ends[1],0,0,0);
    struct kstat socket_stat;
    if (sys(NR_fstat,TOKEN_FD,&socket_stat,0,0)<0 || !gate_init()) {
        sys(NR_close,TOKEN_FD,0,0,0);
        sys(NR_close,ends[0],0,0,0);
        return -1;
    }
    cfg.robust_socket_ino=socket_stat.ino;
    while (pool_count<MAX_VIEWS) {
        long fd=sys(279 /* memfd_create */,"burrow-managed",3,0,0);
        struct kstat st;
        if (fd<0) break;
        if (sys(46 /* ftruncate */,fd,MAX_LENGTH,0,0)<0 ||
            sys(NR_fcntl,fd,1033 /* F_ADD_SEALS */,7,0)<0 ||
            sys(NR_fstat,fd,&st,0,0)<0 || transfer_fd(ends[0],fd)!=1) {
            sys(NR_close,fd,0,0,0);
            break;
        }
        pool[pool_count++]=(struct pool_entry){(int)fd,st.dev,st.ino};
    }
    sys(NR_close,ends[0],0,0,0);
    if (pool_count) return 0;
    sys(NR_close,GATE_FD,0,0,0);
    sys(NR_close,TOKEN_FD,0,0,0);
    return -1;
}

static long create_view(const uint64_t *a) {
    if (!granule || !a[1] || a[1]>MAX_LENGTH || next_generation==UINT64_MAX)
        return ordinary(NR_mmap,a);
    unsigned slot=allocated;
    if (slot==MAX_VIEWS) return ordinary(NR_mmap,a);
    size_t size=(a[1]+granule-1)&~(granule-1);
    long fd=cfg.robust ? transfer_fd(TOKEN_FD,-1) : sys(279 /* memfd_create */,"burrow-managed",3,0,0);
    if (fd<0) return ordinary(NR_mmap,a);
    struct kstat st;
    long result=-1;
    if ((cfg.robust || (sys(46 /* ftruncate */,fd,size,0,0)==0 &&
        sys(NR_fcntl,fd,1033 /* F_ADD_SEALS */,7,0)==0)) &&
        sys(NR_fstat,fd,&st,0,0)==0) {
        long pin=sys6(NR_mmap,0,size,0,SHARED,fd,0);
        if (pin>=0) {
            result=sys6(NR_mmap,0,size,a[2],SHARED,fd,0);
            if (result<0) sys(NR_munmap,pin,size,0,0);
            else {
                views[slot]=(struct view){result,pin,size,st.dev,st.ino,++next_generation};
                __atomic_store_n(&allocated,allocated+1,__ATOMIC_RELEASE);
                uint32_t pid=cfg.robust && gate_ready ? (uint32_t)sys(NR_getpid,0,0,0,0) : 0;
                if (pid && published!=pid) publish_process(pid);
                else if (pid) publish_view(pid,&views[slot]), wake_supervisor();
            }
        }
    }
    sys(NR_close,fd,0,0,0);
    return result>=0 ? result : ordinary(NR_mmap,a);
}

int managed_forget_all(void) {
    abandon();
    return 1;
}

static long managed_call_locked(long nr,const uint64_t *a) {
    /* Never wait inside a signal handler: fork may have copied a held lock.
     * A collision abandons tracking until exec. Pins are bounded. */
    if (__atomic_load_n(&uncertain,__ATOMIC_ACQUIRE)) return ordinary(nr,a);
    if (__atomic_exchange_n(&busy,1,__ATOMIC_ACQUIRE)) {
        abandon();
        return ordinary(nr,a);
    }
    int eligible=nr==NR_mmap && !a[0] && a[2]==(PROT_READ|PROT_WRITE) &&
                 a[3]==ANON_SHARED && (int)a[4]==-1 && !a[5];
    if (nr==NR_munmap || nr==216 /* mremap */ || nr==233 /* madvise */ || nr==NR_mprotect) invalidate(a[0],a[1]);
    if (nr==216 && (a[3]&REMAP_FIXED)) invalidate(a[4],a[2]);
    if (nr==NR_mmap && (a[3]&MAP_FIXED)) invalidate(a[0],a[1]);
    if (nr==216 && !a[1]) abandon(); /* alias of an unknown-length region */
    long r=eligible ? create_view(a) : ordinary(nr,a);
    __atomic_store_n(&busy,0,__ATOMIC_RELEASE);
    return r;
}

long managed_vm_call(long nr,const uint64_t *a) {
    if (cfg.robust && !gate_ready) {
        __atomic_store_n(&uncertain,1,__ATOMIC_RELEASE);
        return ordinary(nr,a);
    }
    return managed_call_locked(nr,a);
}

/* -- Supervisor: no ptrace. It polls the published threads and recovers a dead
 * one's robust futexes from the views it holds itself, as the kernel would at
 * exit: the lock words and list nodes of shared mutexes outlive their owner. */
static long pool_fd(uint64_t inode) {
    for (unsigned i=0;i<pool_count;i++) if (pool[i].inode==inode) return pool[i].fd;
    return -1;
}

/* EPERM (made undumpable): cannot tell, so alive until the process is gone. */
static int alive(uint32_t tid,uint64_t id) {
    uint64_t seen;
    struct { uintptr_t address; size_t length; } here={(uintptr_t)&seen,8}, there={(uintptr_t)&image,8};
    long r=sys6(NR_process_vm_readv,tid,(long)&here,1,(long)&there,1,0);
    return r==8 ? seen==id : r==-EPERM;
}

/* Whether image @id of process @pid has a thread left: its leader may have
 * exited (a zombie, no memory) while other threads still run. */
static int image_alive(uint32_t pid,uint64_t id) {
    if (alive(pid,id)) return 1;
    char path[40]="/proc/";
    memcpy(format_unsigned(path+6,pid),"/task",6);
    long dir=sys(NR_openat,AT_FDCWD,path,O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
    if (dir<0) return 0;
    char entries[4096];
    long n;
    int found=0;
    while (!found && (n=sys(NR_getdents64,dir,entries,sizeof entries,0))>0) {
        for (long at=0;at<n && !found;at+=*(uint16_t *)(entries+at+16)) {
            const char *name=entries+at+19;
            if (*name>='1' && *name<='9') found=alive((uint32_t)parse_unsigned(&name),id);
        }
    }
    sys(NR_close,dir,0,0,0);
    return found;
}

/* A view record of @t's image, sized within its memfd (sealed at MAX_LENGTH). */
static int thread_view(const struct published_thread *t,unsigned i,struct published_view *v) {
    return view_record(i,v) && v->pid==t->pid && v->image==t->image && v->size>=8 && v->size<=MAX_LENGTH;
}

/* The pointer at guest @address of @t's process, if it lies in one of its views. */
static int guest_pointer(const struct published_thread *t,uintptr_t address,uintptr_t *value) {
    struct published_view v;
    for (unsigned i=0;i<PUBLISHED_VIEWS;i++) {
        if (!thread_view(t,i,&v) || address<v.base || address-v.base>v.size-8) continue;
        long fd=pool_fd(v.inode);
        return fd>=0 && sys6(NR_pread64,fd,(long)value,8,(long)(address-v.base),0,0)==8;
    }
    return 0;
}

/* Whether @node is on @t's robust list: its chain of shared nodes leads to the
 * registered head (in private memory, never read). A word that merely holds
 * the dead tid does not, nor does a node past a private one: missed. */
static int listed(const struct published_thread *t,uintptr_t node) {
    for (unsigned n=0;n<2048;n++) {
        uintptr_t next;
        if (!guest_pointer(t,node,&next)) return 0;
        next&=~(uintptr_t)1;
        if (next==t->head) return 1;
        if (!next || next==node) return 0;
        node=next;
    }
    return 0;
}

/* As the kernel's handle_futex_death(): FUTEX_OWNER_DIED, FUTEX_WAITERS kept,
 * then a wake if there are waiters. For a priority-inheritance futex too: the
 * kernel marks it the same way and only skips the wake, and FUTEX_WAKE on one
 * with waiters fails (EINVAL) without effect. Its waiters sleep on the kernel's
 * rt_mutex, which the kernel itself hands over at the owner's exit
 * (exit_pi_state_list), with or without a robust list.
 * Known limits: the pending entry (taken, not yet linked, or unlinked, not yet
 * released) lives only in the dead thread's private head, so it is missed; and
 * a tid that this image reuses within one round (20 ms) hides the death.
 * ponytail: scans each view of the process (up to 1 MiB) per dead thread. */
static void recover(const struct published_thread *t) {
    struct published_view v;
    for (unsigned i=0;i<PUBLISHED_VIEWS;i++) {
        if (!thread_view(t,i,&v)) continue;
        long fd=pool_fd(v.inode);
        long alias=fd<0 ? -1 : sys6(NR_mmap,0,v.size,PROT_READ|PROT_WRITE,SHARED,fd,0);
        if (alias<0) continue;
        uint32_t *word=(uint32_t *)alias;
        for (size_t n=0;n<v.size/4;n++) {
            uint32_t before=__atomic_load_n(&word[n],__ATOMIC_ACQUIRE);
            if ((before&0x3fffffffU)!=t->tid || !listed(t,v.base+n*4-t->offset)) continue;
            while ((before&0x3fffffffU)==t->tid) {
                uint32_t after=(before&0x80000000U)|0x40000000U; /* FUTEX_WAITERS kept, FUTEX_OWNER_DIED */
                if (__atomic_compare_exchange_n(&word[n],&before,after,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) {
                    if (after&0x80000000U) sys(98 /* futex */,&word[n],1 /* WAKE */,1,0);
                    break;
                }
            }
        }
        sys(NR_munmap,alias,v.size,0,0);
    }
}

/* One round; whether anything is published (then it is called again soon). */
int managed_supervise(void) {
    int watching=0;
    for (unsigned i=0;i<PUBLISHED_THREADS;i++) {
        struct published_thread *t=&gate.threads[i];
        uint32_t pid=__atomic_load_n(&t->pid,__ATOMIC_ACQUIRE);
        if (!pid) continue;
        watching=1;
        if (pid==~0u) continue;
        struct published_thread copy=*t;
        copy.pid=pid;
        if (alive(copy.tid,copy.image)) continue;
        recover(&copy);
        __atomic_store_n(&t->pid,0,__ATOMIC_RELEASE);
    }
    /* A view goes with its image, once no thread of it is left to recover. */
    for (unsigned i=0;i<PUBLISHED_VIEWS;i++) {
        struct published_view v;
        if (__atomic_load_n(&gate.views[i].pid,__ATOMIC_ACQUIRE)) watching=1;
        if (!view_record(i,&v) || image_alive(v.pid,v.image)) continue;
        unsigned n=0;
        while (n<PUBLISHED_THREADS && !(__atomic_load_n(&gate.threads[n].pid,__ATOMIC_ACQUIRE)==v.pid &&
               gate.threads[n].image==v.image)) n++;
        uint32_t expected=v.pid; /* still the record copied above */
        if (n==PUBLISHED_THREADS && __atomic_load_n(&gate.views[i].seq,__ATOMIC_ACQUIRE)==v.seq)
            __atomic_compare_exchange_n(&gate.views[i].pid,&expected,0,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED);
    }
    return watching;
}

unsigned managed_wakes(void) { return __atomic_load_n(&gate.wake,__ATOMIC_ACQUIRE); }

/* Until a guest publishes, a signal arrives (its handler pokes), or the next round. */
void managed_wait(unsigned seen,int watching) {
    struct { long seconds, nanoseconds; } round={0,20*1000*1000};
    sys(98 /* futex */,&gate.wake,0 /* WAIT */,seen,watching ? (long)&round : 0);
}

static unsigned long parse_hex(const char **text) {
    unsigned long value=0;
    for (;;) {
        int ch=**text, digit;
        if (ch>='0' && ch<='9') digit=ch-'0';
        else if (ch>='a' && ch<='f') digit=ch-'a'+10;
        else break;
        value=value*16+digit;
        ++*text;
    }
    return value;
}

/* Whether every mapping in [start, end) is private (not one is missing or
 * shared), by the kernel's own list. */
static int all_private(uintptr_t start,uintptr_t end) {
    long fd=sys(NR_openat,AT_FDCWD,"/proc/self/maps",O_RDONLY|O_CLOEXEC,0);
    if (fd<0) return 0;
    char chunk[2048], line[192];
    size_t used=0;
    uintptr_t covered=start;
    int ok=1;
    long size;
    while (ok && covered<end && (size=sys(NR_read,fd,chunk,sizeof(chunk),0))>0) {
        for (long i=0;i<size && ok && covered<end;i++) {
            if (chunk[i]!='\n') {
                if (used<sizeof(line)-1) line[used++]=chunk[i];
                continue;
            }
            line[used]=0;
            used=0;
            const char *at=line;
            uintptr_t from=parse_hex(&at);
            if (*at++!='-') continue;
            uintptr_t to=parse_hex(&at);
            if (to<=covered) continue;
            if (from>covered || at[0]!=' ' || at[4]!='p') ok=0; /* a hole, a shared mapping */
            else covered=to;
        }
    }
    sys(NR_close,fd,0,0,0);
    return ok && covered>=end;
}

/* mprotect() to executable that SELinux refused (execmod): apps may not run
 * what they wrote into a private mapping of a file, and Wine relocates a DLL
 * it mapped before it makes the code executable ("failed to set protection,
 * noexec filesystem?"). Anonymous memory they may: the range becomes a copy
 * of itself there, put in place in one step. The file is no longer named in
 * /proc/self/maps. shortcut: what another thread writes during the copy is
 * lost; loaders write before they publish the mapping. */
long managed_exec_private(const uint64_t *a) {
    if (!granule || (a[0]&(granule-1)) || !a[1]) return -EACCES;
    uintptr_t start=a[0];
    size_t size=(a[1]+granule-1)&~(granule-1);
    if (start+size<start || !all_private(start,start+size)) return -EACCES;
    if (sys(NR_mprotect,start,size,PROT_READ,0)<0) return -EACCES;
    long copy=sys6(NR_mmap,0,(long)size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (copy<0 && copy>-4096) return -EACCES;
    memcpy((void*)copy,(const void*)start,size);
    long moved=sys6(216 /* mremap */,copy,(long)size,(long)size,3 /* MREMAP_MAYMOVE | MREMAP_FIXED */,(long)start,0);
    if ((uintptr_t)moved!=start) {
        sys(NR_munmap,copy,size,0,0);
        return -EACCES;
    }
    return sys(NR_mprotect,start,size,a[2],0);
}
