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
    gate_ready=attach_gate();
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
    struct shared_space space; /* /dev/shm, summed by the guests that write there (shm.c) */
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

/* With statistics on (-s): every publication and every recovery decision, one
 * line each, appended to <stats>.robust.log by whichever process makes it
 * (O_APPEND: lines stay whole). Opened per line: a guest's fd table is its own. */
#define LOG_CAP (16L<<20)
struct line { char text[384]; unsigned used; };
static void put(struct line *l,const char *s) {
    while (*s && l->used<sizeof l->text-2) l->text[l->used++]=*s++;
}
static void put_number(struct line *l,const char *key,unsigned long value,int hex) {
    char digits[24], *p=digits+sizeof digits;
    *--p=0;
    do *--p="0123456789abcdef"[value%(hex?16:10)]; while ((value/=(hex?16:10)));
    put(l," "); put(l,key); put(l,hex?"=0x":"="); put(l,p);
}
#define DEC(l,key,v) put_number(l,key,(unsigned long)(v),0)
#define HEX(l,key,v) put_number(l,key,(unsigned long)(v),1)
static void log_begin(struct line *l,const char *event) {
    struct { long seconds, nanoseconds; } now={0,0};
    sys(113 /* clock_gettime */,0 /* CLOCK_REALTIME */,(long)&now,0,0);
    l->used=0;
    char ms[4]={(char)('0'+now.nanoseconds/100000000),(char)('0'+now.nanoseconds/10000000%10),(char)('0'+now.nanoseconds/1000000%10),0};
    char seconds[24];
    *format_unsigned(seconds,(unsigned long)now.seconds)=0;
    put(l,seconds); put(l,"."); put(l,ms);
    DEC(l,"by",sys(NR_getpid,0,0,0,0));
    put(l," "); put(l,event);
}
static void log_end(struct line *l) {
    char path[sizeof cfg.stats+16];
    long n=copy(path,sizeof path-12,cfg.stats);
    if (n<0) return;
    memcpy(path+n,".robust.log",12);
    long fd=sys(NR_openat,AT_FDCWD,path,1 /* O_WRONLY */|0x400 /* O_APPEND */|O_CREAT|O_CLOEXEC,0600);
    if (fd<0) return;
    struct kstat st;
    l->text[l->used++]='\n';
    if (sys(NR_fstat,fd,&st,0,0)==0 && st.size<LOG_CAP) sys(NR_write,fd,l->text,l->used,0);
    sys(NR_close,fd,0,0,0);
}
#define LOGGING (cfg.stats[0])

void managed_poke(void) { __atomic_add_fetch(&gate.wake,1,__ATOMIC_RELEASE); }
static void wake_supervisor(void) {
    managed_poke();
    sys(98 /* futex */,&gate.wake,1 /* WAKE */,1,0);
}

static void publish_view(uint32_t pid,const struct view *v) {
    if (!__atomic_load_n(&image,__ATOMIC_ACQUIRE)) return;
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
        if (LOGGING) {
            struct line l;
            log_begin(&l,"publish view");
            DEC(&l,"slot",i); DEC(&l,"pid",pid); DEC(&l,"image",image);
            HEX(&l,"base",v->base); HEX(&l,"size",v->size); DEC(&l,"inode",v->inode);
            log_end(&l);
        }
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
        if (__atomic_load_n(&p->pid,__ATOMIC_ACQUIRE)!=published || p->image!=image || (base && p->base!=base)) continue;
        uintptr_t gone=p->base;
        __atomic_store_n(&p->pid,0,__ATOMIC_RELEASE);
        if (LOGGING) {
            struct line l;
            log_begin(&l,base ? "unpublish view" : "unpublish view (tracking abandoned)");
            DEC(&l,"slot",i); DEC(&l,"pid",published); DEC(&l,"image",image); HEX(&l,"base",gone);
            log_end(&l);
        }
    }
}

static void abandon(void) {
    __atomic_store_n(&uncertain,1,__ATOMIC_RELEASE);
    unpublish(0);
}

static void log_thread(const char *event,unsigned slot,const struct published_thread *t) {
    struct line l;
    log_begin(&l,event);
    DEC(&l,"slot",slot); DEC(&l,"pid",t->pid); DEC(&l,"tid",t->tid); DEC(&l,"image",t->image);
    HEX(&l,"head",t->head); DEC(&l,"offset",t->offset);
    log_end(&l);
}

void managed_publish_thread(long pid,long tid,uintptr_t head) {
    int64_t offset;
    uint64_t id=__atomic_load_n(&image,__ATOMIC_ACQUIRE);
    if (!id || !robust_read(tid,head+sizeof(uintptr_t),&offset,sizeof offset)) return;
    for (unsigned i=0;i<PUBLISHED_THREADS;i++) {
        struct published_thread *t=&gate.threads[i];
        if (__atomic_load_n(&t->pid,__ATOMIC_ACQUIRE)==(uint32_t)pid && t->tid==(uint32_t)tid && t->image==id) {
            t->head=head; t->offset=offset; /* this thread again, alive: the supervisor leaves it alone */
            if (LOGGING) log_thread("publish thread (again)",i,t);
            return;
        }
    }
    for (unsigned i=0;i<PUBLISHED_THREADS;i++) {
        struct published_thread *t=&gate.threads[i];
        uint32_t expected=0;
        if (!__atomic_compare_exchange_n(&t->pid,&expected,~0u,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)) continue;
        t->tid=(uint32_t)tid; t->image=id; t->head=head; t->offset=offset;
        __atomic_store_n(&t->pid,(uint32_t)pid,__ATOMIC_RELEASE);
        if (LOGGING) log_thread("publish thread",i,t);
        return;
    }
}

/* Once per process image with views (a fork child too): its views, and the
 * threads that registered before it had any. Threads can get here at once:
 * one id for the image (a record with another would read as an exec), set
 * before published, which lets the others publish alone. */
static void publish_process(uint32_t pid) {
    uint64_t expected=0, fresh=__atomic_load_n(&image,__ATOMIC_ACQUIRE) ? 0 : __atomic_add_fetch(&gate.images,1,__ATOMIC_RELAXED);
    if (fresh) __atomic_compare_exchange_n(&image,&expected,fresh,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
    __atomic_store_n(&published,pid,__ATOMIC_RELEASE);
    for (unsigned i=0;i<allocated;i++) if (views[i].generation) publish_view(pid,&views[i]);
    robust_publish(pid);
    wake_supervisor();
}

/* set_robust_list() of @tid, in a process that may share robust futexes. */
void managed_thread(long tid,uintptr_t head) {
    if (!gate_ready || !__atomic_load_n(&allocated,__ATOMIC_ACQUIRE) || __atomic_load_n(&uncertain,__ATOMIC_ACQUIRE)) return;
    uint32_t pid=(uint32_t)sys(NR_getpid,0,0,0,0);
    if (__atomic_load_n(&published,__ATOMIC_ACQUIRE)!=pid) publish_process(pid);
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
    long fd=transfer_fd(TOKEN_FD,-1); /* the supervisor's own copy, sealed at MAX_LENGTH: it reads the view after us */
    if (fd<0) return ordinary(NR_mmap,a);
    struct kstat st;
    long result=-1;
    if (sys(NR_fstat,fd,&st,0,0)==0) {
        long pin=sys6(NR_mmap,0,size,0,SHARED,fd,0);
        if (pin>=0) {
            result=sys6(NR_mmap,0,size,a[2],SHARED,fd,0);
            if (result<0) sys(NR_munmap,pin,size,0,0);
            else {
                views[slot]=(struct view){result,pin,size,st.dev,st.ino,++next_generation};
                __atomic_store_n(&allocated,allocated+1,__ATOMIC_RELEASE);
                uint32_t pid=gate_ready ? (uint32_t)sys(NR_getpid,0,0,0,0) : 0;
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
    if (!gate_ready) {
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

/* What reading @tid's image id says. GONE only on ESRCH: no such task, or one
 * without memory (an exited thread, a zombie leader). Any other failure proves
 * nothing (EPERM: undumpable; EFAULT, ENOMEM: memory pressure on a phone), so
 * the thread is kept for the next round: recovering a live owner's lock
 * corrupts it, missing a dead one's only leaves it held. OTHER: another image
 * (an exec, or the tid reused); never recovered, as ptrace never saw an exec. */
enum { LIVE, GONE, OTHER, UNSURE };
static int probe(uint32_t tid,uint64_t id,long *result) {
    uint64_t seen;
    struct { uintptr_t address; size_t length; } here={(uintptr_t)&seen,8}, there={(uintptr_t)&image,8};
    long r=sys6(NR_process_vm_readv,tid,(long)&here,1,(long)&there,1,0);
    *result=r==8 ? (long)seen : r;
    if (r==8) return seen==id ? LIVE : OTHER;
    return r==-ESRCH ? GONE : UNSURE;
}

static int alive(uint32_t tid,uint64_t id) {
    long r;
    int state=probe(tid,id,&r);
    return state==LIVE || state==UNSURE;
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
/* The chain length to the head (1: @node is the oldest entry), or 0. */
static unsigned listed(const struct published_thread *t,uintptr_t node) {
    for (unsigned n=1;n<=2048;n++) {
        uintptr_t next;
        if (!guest_pointer(t,node,&next)) return 0;
        next&=~(uintptr_t)1;
        if (next==t->head) return n;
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
        /* Listed words first: whether one is PI shows only in the pointer to it
         * from the next newer entry (the newest one's is in the private head). */
        struct { size_t n; uintptr_t node, next; unsigned chain; } found[64];
        unsigned count=0;
        for (size_t n=0;n<v.size/4 && count<64;n++) {
            uint32_t before=__atomic_load_n(&word[n],__ATOMIC_ACQUIRE);
            if ((before&0x3fffffffU)!=t->tid) continue;
            uintptr_t node=v.base+n*4-t->offset, next=0;
            unsigned chain=listed(t,node);
            if (!chain) continue;
            guest_pointer(t,node,&next);
            found[count++]=(typeof(found[0])){n,node,next,chain};
        }
        for (unsigned c=0;c<count;c++) {
            const char *pi="unknown (newest)";
            for (unsigned d=0;d<count;d++) {
                if (found[d].next==(found[c].node|1)) pi="yes";
                else if (found[d].next==found[c].node) pi="no";
            }
            uint32_t *lock=&word[found[c].n];
            uint32_t before=__atomic_load_n(lock,__ATOMIC_ACQUIRE), after=before;
            while ((before&0x3fffffffU)==t->tid) {
                after=(before&0x80000000U)|0x40000000U; /* FUTEX_WAITERS kept, FUTEX_OWNER_DIED */
                if (__atomic_compare_exchange_n(lock,&before,after,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) {
                    if (after&0x80000000U) sys(98 /* futex */,lock,1 /* WAKE */,1,0);
                    break;
                }
                after=before;
            }
            if (LOGGING) {
                struct line l;
                log_begin(&l,after!=before ? "change" : "unchanged (no longer the dead tid's)");
                DEC(&l,"view_pid",v.pid); HEX(&l,"base",v.base); DEC(&l,"inode",v.inode);
                HEX(&l,"address",v.base+found[c].n*4); HEX(&l,"old",before); HEX(&l,"new",after);
                DEC(&l,"chain",found[c].chain); put(&l," pi="); put(&l,pi);
                DEC(&l,"dead_tid",t->tid);
                log_end(&l);
            }
        }
        sys(NR_munmap,alias,v.size,0,0);
    }
}

static void log_decision(const char *event,const struct published_thread *t,long result,long member) {
    struct line l;
    log_begin(&l,event);
    DEC(&l,"pid",t->pid); DEC(&l,"tid",t->tid); DEC(&l,"image",t->image);
    if (result<0) DEC(&l,"read_errno",-result); else DEC(&l,"read_image",result);
    if (member<0) DEC(&l,"tgkill_errno",-member); else put(&l," tgkill=0");
    log_end(&l);
}

static long logged[PUBLISHED_THREADS]; /* the last undecided result logged per record */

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
        long result;
        int state=probe(copy.tid,copy.image,&result);
        /* LIVE yet no longer a thread of its process: the tid was reused by a
         * relative with the same image (fork keeps it). The first one is gone,
         * but the tid in its words may now be the new thread's: leave them. */
        long member=state==LIVE ? sys(NR_tgkill,copy.pid,copy.tid,0,0) : 0;
        if (state==LIVE && member!=-ESRCH) { logged[i]=0; continue; }
        if (state==UNSURE) {
            if (LOGGING && logged[i]!=result) log_decision("undecided, kept",&copy,result,member);
            logged[i]=result;
            continue;
        }
        if (LOGGING) log_decision(state==GONE ? "dead (ESRCH), recovering" :
                                  state==OTHER ? "other image (exec or tid reused), dropped" :
                                  "tid reused in the image, dropped",&copy,result,member);
        if (state==GONE) recover(&copy);
        logged[i]=0;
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
        if (n==PUBLISHED_THREADS && __atomic_load_n(&gate.views[i].seq,__ATOMIC_ACQUIRE)==v.seq &&
            __atomic_compare_exchange_n(&gate.views[i].pid,&expected,0,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED) && LOGGING) {
            struct line l;
            log_begin(&l,"view dropped with its image");
            DEC(&l,"slot",i); DEC(&l,"pid",v.pid); DEC(&l,"image",v.image); HEX(&l,"base",v.base); DEC(&l,"inode",v.inode);
            log_end(&l);
        }
    }
    return watching;
}

unsigned managed_wakes(void) { return __atomic_load_n(&gate.wake,__ATOMIC_ACQUIRE); }

/* The counters of the shared page, for a process that has it mapped: /dev/shm's sum (shm.c). */
struct shared_space* managed_space(void) { return gate_ready ? &gate.space : 0; }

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
