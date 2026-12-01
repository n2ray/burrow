/* Experimental guest-side lifetime ledger. An fd number can be recycled;
 * a separate PROT_NONE mapping pins the sealed backing after fd close.
 * In robust mode the independent supervisor retains its own object references. */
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

/* Dedicated page in Burrow's fixed image; cannot collide with normal app mappings. */
static unsigned gate_page[65536/sizeof(unsigned)] __attribute__((aligned(65536)));
static int attach_gate(void) {
    struct kstat st;
    if (!cfg.robust_gate_ino || sys(NR_fstat,GATE_FD,&st,0,0)<0 ||
        st.ino!=cfg.robust_gate_ino || st.size!=sizeof gate_page) return 0;
    return sys6(NR_mmap,(long)gate_page,sizeof gate_page,PROT_READ|PROT_WRITE,
                SHARED|MAP_FIXED,GATE_FD,0)==(long)gate_page;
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

/* Reader tokens guard VMA changes. A task killed while holding a token
 * conservatively disables recovery for this session, not ordinary mappings.
 * Writers never wait; readers retry only while a live cleanup is in progress. */
#define GATE_WRITER (1U<<31)
static int lock_gate(int writer) {
    if (!gate_ready) return 0;
    unsigned state=__atomic_load_n(gate_page,__ATOMIC_ACQUIRE);
    for (;;) {
        if (writer ? state!=0 : state>=GATE_WRITER-1) return 0;
        unsigned updated=writer?GATE_WRITER:state+1;
        if (__atomic_compare_exchange_n(gate_page,&state,updated,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) return 1;
    }
}

static void unlock_gate(int writer) {
    if (writer) __atomic_store_n(gate_page,0,__ATOMIC_RELEASE);
    else __atomic_fetch_sub(gate_page,1,__ATOMIC_RELEASE);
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
                allocated++;
            }
        }
    }
    sys(NR_close,fd,0,0,0);
    return result>=0 ? result : ordinary(NR_mmap,a);
}

int managed_forget_all(void) {
    if (!cfg.robust || !gate_ready) {
        __atomic_store_n(&uncertain,1,__ATOMIC_RELEASE);
        return 1;
    }
    if (!lock_gate(0)) return 0;
    __atomic_store_n(&uncertain,1,__ATOMIC_RELEASE);
    unlock_gate(0);
    return 1;
}

static long managed_call_locked(long nr,const uint64_t *a) {
    /* Never wait inside a signal handler: fork may have copied a held lock.
     * A collision abandons tracking until exec. Pins are bounded. */
    if (__atomic_load_n(&uncertain,__ATOMIC_ACQUIRE)) return ordinary(nr,a);
    if (__atomic_exchange_n(&busy,1,__ATOMIC_ACQUIRE)) {
        __atomic_store_n(&uncertain,1,__ATOMIC_RELEASE);
        return ordinary(nr,a);
    }
    int eligible=nr==NR_mmap && !a[0] && a[2]==(PROT_READ|PROT_WRITE) &&
                 a[3]==ANON_SHARED && (int)a[4]==-1 && !a[5];
    if (nr==NR_munmap || nr==216 /* mremap */ || nr==233 /* madvise */ || nr==NR_mprotect) invalidate(a[0],a[1]);
    if (nr==216 && (a[3]&REMAP_FIXED)) invalidate(a[4],a[2]);
    if (nr==NR_mmap && (a[3]&MAP_FIXED)) invalidate(a[0],a[1]);
    if (nr==216 && !a[1]) __atomic_store_n(&uncertain,1,__ATOMIC_RELEASE); /* alias of an unknown-length region */
    long r=eligible ? create_view(a) : ordinary(nr,a);
    __atomic_store_n(&busy,0,__ATOMIC_RELEASE);
    return r;
}

long managed_vm_call(long nr,const uint64_t *a) {
    if (!cfg.robust) return managed_call_locked(nr,a);
    if (!gate_ready) {
        __atomic_store_n(&uncertain,1,__ATOMIC_RELEASE);
        return ordinary(nr,a);
    }
    if (!lock_gate(0)) return -11 /* EAGAIN */;
    long result=managed_call_locked(nr,a);
    unlock_gate(0);
    return result;
}

/* Verify the guest address against the kernel's VMA metadata, independently
 * of the in-guest ledger. Match the file offset as well as dev/inode. */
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

static int vma_matches(const char *line, const struct view *v,uintptr_t word) {
    uintptr_t start=parse_hex(&line);
    if (*line++!='-') return 0;
    uintptr_t end=parse_hex(&line);
    if (start!=v->base || end-start!=v->size || word<start || word-start>v->size-4) return 0;
    if (!starts_with(line," rw-s ")) return 0;
    line+=6;
    if (parse_hex(&line)!=0 || *line++!=' ') return 0;
    unsigned long major=parse_hex(&line);
    if (*line++!=':') return 0;
    unsigned long minor=parse_hex(&line);
    while (*line==' ') line++;
    uint64_t dev=((major&0xfff)<<8)|(minor&0xff)|((minor&~0xffUL)<<12)|((major&~0xfffUL)<<32);
    return dev==v->device && parse_unsigned(&line)==v->inode;
}

static int mapped_at_exit(long tid,const struct view *v,uintptr_t word) {
    char path[40]="/proc/";
    char *end=format_unsigned(path+6,tid);
    memcpy(end,"/maps",6);
    long fd=sys(NR_openat,AT_FDCWD,path,O_RDONLY|O_CLOEXEC,0);
    if (fd<0) return 0;
    char chunk[2048], line[192];
    size_t used=0;
    int match=0;
    long size;
    while (!match && (size=sys(NR_read,fd,chunk,sizeof(chunk),0))>0) {
        for (long i=0;i<size;i++) {
            if (chunk[i]=='\n') {
                line[used]=0;
                if (vma_matches(line,v,word)) { match=1; break; }
                used=0;
            } else if (used<sizeof(line)-1) line[used++]=chunk[i];
        }
    }
    sys(NR_close,fd,0,0,0);
    return match;
}

static int stable(long tid) {
    unsigned changing=1, abandoned=1;
    return robust_read(tid,(uintptr_t)&busy,&changing,sizeof changing) && !changing &&
           robust_read(tid,(uintptr_t)&uncertain,&abandoned,sizeof abandoned) && !abandoned;
}

static void mark_owner(long tid,uintptr_t node,uintptr_t word) {
    if (tid<=0 || tid>0x3fffffff || (word&3) || !stable(tid)) return;
    struct view saved[MAX_VIEWS];
    if (!robust_read(tid,(uintptr_t)views,saved,sizeof saved)) return;
    for (unsigned n=0;n<MAX_VIEWS;n++) {
        struct view *v=&saved[n];
        if (!v->generation || v->size<8 || v->size>MAX_LENGTH ||
            word<v->base || word-v->base>v->size-4 ||
            node<v->base || node-v->base>v->size-sizeof(uintptr_t)) continue;
        for (unsigned i=0;i<pool_count;i++) {
            if (pool[i].device!=v->device || pool[i].inode!=v->inode) continue;
            if (!mapped_at_exit(tid,v,word)) return;
            long alias=sys6(NR_mmap,0,v->size,PROT_READ|PROT_WRITE,SHARED,pool[i].fd,0);
            if (alias<0) return;
            struct view current;
            if (robust_read(tid,(uintptr_t)&views[n],&current,sizeof current) &&
                !memcmp(v,&current,sizeof current) && stable(tid)) {
                uint32_t *lock=(uint32_t *)(alias+(word-v->base));
                uint32_t before=__atomic_load_n(lock,__ATOMIC_ACQUIRE);
                while ((before&0x7fffffffU)==(uint32_t)tid) {
                    uint32_t after=(before&0x80000000U)|0x40000000U;
                    if (__atomic_compare_exchange_n(lock,&before,after,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) {
                        if (after&0x80000000U) sys(98 /* futex */,lock,1 /* WAKE */,1,0);
                        break;
                    }
                }
            }
            sys(NR_munmap,alias,v->size,0,0);
            return;
        }
    }
}


void managed_owner_died(long tid,uintptr_t node,uintptr_t word) {
    if (!lock_gate(1)) return;
    mark_owner(tid,node,word);
    unlock_gate(1);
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
