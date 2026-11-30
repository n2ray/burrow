/* Experimental guest-side lifetime ledger. An fd number can be recycled;
 * a separate PROT_NONE mapping pins the sealed backing after fd close.
 * No remote access or recovery writes are performed by this module. */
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

void managed_page_size(unsigned long size) { granule=size; }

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

static long create_view(const uint64_t *a) {
    if (!granule || !a[1] || a[1]>MAX_LENGTH || next_generation==UINT64_MAX)
        return ordinary(NR_mmap,a);
    unsigned slot=allocated;
    if (slot==MAX_VIEWS) return ordinary(NR_mmap,a);
    size_t size=(a[1]+granule-1)&~(granule-1);
    long fd=sys(279 /* memfd_create */,"burrow-managed",3 /* CLOEXEC|ALLOW_SEALING */,0,0);
    if (fd<0) return ordinary(NR_mmap,a);
    struct kstat st;
    long result=-1;
    if (sys(46 /* ftruncate */,fd,size,0,0)==0 &&
        sys(NR_fcntl,fd,1033 /* F_ADD_SEALS */,7 /* SEAL|SHRINK|GROW */,0)==0 &&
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

void managed_forget_all(void) { __atomic_store_n(&uncertain,1,__ATOMIC_RELEASE); }

long managed_vm_call(long nr,const uint64_t *a) {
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
    if (nr==216 && !a[1]) managed_forget_all(); /* alias of an unknown-length region */
    long r=eligible ? create_view(a) : ordinary(nr,a);
    __atomic_store_n(&busy,0,__ATOMIC_RELEASE);
    return r;
}
