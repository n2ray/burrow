/* Opt-in Linux/glibc ABI experiment for explicitly initialized robust mutexes.
 * Every participant must load this library and use the same private directory.
 * Fork while holding a lock and pthread_cond_wait are outside this prototype. */
#define _GNU_SOURCE
#include <pthread.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

struct token { uint64_t magic; char name[7]; };
static const uint64_t tag = UINT64_C(0x5844524f42555354);
_Static_assert(sizeof(struct token) <= sizeof(pthread_mutex_t), "mutex storage");
struct held { pthread_mutex_t *mutex; int fd; int inconsistent; struct held *next; };
static pthread_key_t owners;
static pthread_once_t once = PTHREAD_ONCE_INIT;
static int key_error;
static void release_thread(void *list) {
    struct held *p = list;
    while (p) { struct held *next = p->next; close(p->fd); free(p); p = next; }
}
static void init_key(void) { key_error = pthread_key_create(&owners, release_thread); }
static int tagged(pthread_mutex_t *m) {
    uint64_t id;
    memcpy(&id, m, sizeof id);
    return id == tag;
}
static int path_for(char *path, size_t n, const char *suffix) {
    const char *dir = getenv("BURROW_ROBUST_DIR");
    struct stat st;
    if (!dir || stat(dir, &st) || !S_ISDIR(st.st_mode) || (st.st_mode & 077)) return EACCES;
    int len = snprintf(path, n, "%s/l-%s", dir, suffix);
    return len < 0 || (size_t)len >= n ? ENAMETOOLONG : 0;
}
#define REAL(fn) ((__typeof__(&fn))dlsym(RTLD_NEXT, #fn))
int pthread_mutex_init(pthread_mutex_t *m, const pthread_mutexattr_t *a) {
    int robust, type, protocol;
    if (!a || pthread_mutexattr_getrobust(a,&robust) || robust != PTHREAD_MUTEX_ROBUST)
        return REAL(pthread_mutex_init)(m,a);
    pthread_mutexattr_gettype(a,&type);
    pthread_mutexattr_getprotocol(a,&protocol);
    if (type != PTHREAD_MUTEX_NORMAL || protocol != PTHREAD_PRIO_NONE) return ENOTSUP;
    char path[4096]; int e = path_for(path,sizeof path,"XXXXXX");
    if (e) return e;
    int fd = mkostemp(path,O_CLOEXEC);
    if (fd < 0) return errno;
    if (write(fd,"C",1) != 1) { e=errno ? errno : EIO; close(fd); unlink(path); return e; }
    close(fd);
    struct token t = {.magic=tag};
    memcpy(t.name,path+strlen(path)-6,6);
    memset(m,0,sizeof *m); memcpy(m,&t,sizeof t); return 0;
}
static int token_path(pthread_mutex_t *m,char *path,size_t n) {
    struct token t; memcpy(&t,m,sizeof t); t.name[6]=0;
    return path_for(path,n,t.name);
}
static int acquire(pthread_mutex_t *m, int nonblock) {
    pthread_once(&once,init_key); if (key_error) return key_error;
    char path[4096]; int e=token_path(m,path,sizeof path);
    if (e) return e;
    struct held *p=calloc(1,sizeof *p); if (!p) return ENOMEM;
    int fd=open(path,O_RDWR|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) { e=errno; free(p); return e; }
    while (flock(fd,LOCK_EX|(nonblock?LOCK_NB:0))<0) {
        if (errno==EINTR) continue;
        e=errno==EWOULDBLOCK?EBUSY:errno; goto fail;
    }
    char state;
    if (pread(fd,&state,1,0)!=1) { e=EIO; goto fail; }
    if (state=='N') { e=ENOTRECOVERABLE; goto fail; }
    if (state!='C' && state!='D') { e=EIO; goto fail; }
    p->mutex=m; p->fd=fd; p->inconsistent=state=='D'; p->next=pthread_getspecific(owners);
    e=pthread_setspecific(owners,p); if (e) goto fail;
    if (pwrite(fd,"D",1,0)!=1) { pthread_setspecific(owners,p->next); e=EIO; goto fail; }
    return p->inconsistent?EOWNERDEAD:0;
fail:
    close(fd); free(p); return e;
}
int pthread_mutex_lock(pthread_mutex_t *m) {
    return tagged(m)?acquire(m,0):REAL(pthread_mutex_lock)(m);
}
int pthread_mutex_trylock(pthread_mutex_t *m) {
    return tagged(m)?acquire(m,1):REAL(pthread_mutex_trylock)(m);
}
int pthread_mutex_timedlock(pthread_mutex_t *m,const struct timespec *end) {
    if (!tagged(m)) return REAL(pthread_mutex_timedlock)(m,end);
    for (;;) {
        int e=acquire(m,1);
        if (e!=EBUSY) return e;
        if (end->tv_nsec<0 || end->tv_nsec>=1000000000) return EINVAL;
        struct timespec now; clock_gettime(CLOCK_REALTIME,&now);
        if (now.tv_sec>end->tv_sec || (now.tv_sec==end->tv_sec && now.tv_nsec>=end->tv_nsec))
            return ETIMEDOUT;
        nanosleep(&(struct timespec){0,1000000},NULL);
    }
}
int pthread_mutex_consistent(pthread_mutex_t *m) {
    if (!tagged(m)) return REAL(pthread_mutex_consistent)(m);
    pthread_once(&once,init_key); if (key_error) return key_error;
    for (struct held *p=pthread_getspecific(owners);p;p=p->next)
        if (p->mutex==m && p->inconsistent) { p->inconsistent=0; return 0; }
    return EINVAL;
}
int pthread_mutex_unlock(pthread_mutex_t *m) {
    if (!tagged(m)) return REAL(pthread_mutex_unlock)(m);
    pthread_once(&once,init_key); if (key_error) return key_error;
    struct held *head=pthread_getspecific(owners), **link=&head;
    while (*link && (*link)->mutex!=m) link=&(*link)->next;
    if (!*link) return EPERM;
    struct held *p=*link;
    if (pwrite(p->fd,p->inconsistent?"N":"C",1,0)!=1) return EIO;
    *link=p->next; pthread_setspecific(owners,head); close(p->fd); free(p); return 0;
}
int pthread_mutex_destroy(pthread_mutex_t *m) {
    if (!tagged(m)) return REAL(pthread_mutex_destroy)(m);
    char path[4096]; int e=token_path(m,path,sizeof path);
    if (e) return e;
    if (unlink(path)) return errno;
    memset(m,0,sizeof *m); return 0;
}
