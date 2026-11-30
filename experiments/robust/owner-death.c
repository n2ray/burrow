#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static struct shared { pthread_mutex_t mutex; int data; } *s;
static int gate[2], ready[2], contended[2], early, repair;
static void send_byte(int fd) { assert(write(fd,"x",1)==1); }
static void recv_byte(int fd) { char c; assert(read(fd,&c,1)==1); }
static void *owner(void *unused) {
    (void)unused;
    assert(pthread_mutex_lock(&s->mutex)==0);
    s->data=7;
    send_byte(ready[1]); recv_byte(gate[0]);
    return NULL;
}
static void *waiter(void *unused) {
    (void)unused;
    if (early) {
        assert(pthread_mutex_trylock(&s->mutex)==EBUSY); send_byte(contended[1]);
    }
    struct timespec deadline; clock_gettime(CLOCK_REALTIME,&deadline); deadline.tv_sec+=2;
    int rc=pthread_mutex_timedlock(&s->mutex,&deadline);
    printf("lock=%d (%s)\n",rc,strerror(rc)); fflush(stdout);
    if (rc!=EOWNERDEAD) return (void*)1;
    assert(s->data==7);
    if (repair) { s->data=9; assert(pthread_mutex_consistent(&s->mutex)==0); }
    assert(pthread_mutex_unlock(&s->mutex)==0);
    return NULL;
}
int main(int argc,char **argv) {
    assert(argc==4);
    int process=!strcmp(argv[1],"kill"); early=atoi(argv[2]); repair=atoi(argv[3]);
    alarm(8);
    s=mmap(NULL,sizeof *s,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(s!=MAP_FAILED);
    pthread_mutexattr_t a; assert(!pthread_mutexattr_init(&a));
    assert(!pthread_mutexattr_setrobust(&a,PTHREAD_MUTEX_ROBUST));
    assert(!pthread_mutexattr_setpshared(&a,PTHREAD_PROCESS_SHARED));
    assert(!pthread_mutex_init(&s->mutex,&a)); assert(!pthread_mutexattr_destroy(&a));
    assert(!pipe(gate) && !pipe(ready) && !pipe(contended));
    pthread_t worker, waiting; pid_t pid=0;
    if (process) { pid=fork(); assert(pid>=0); if (!pid) { owner(NULL); _exit(3); } }
    else assert(!pthread_create(&worker,NULL,owner,NULL));
    recv_byte(ready[0]);
    if (early) { assert(!pthread_create(&waiting,NULL,waiter,NULL)); recv_byte(contended[0]); }
    if (process) { int status; assert(!kill(pid,SIGKILL)); assert(waitpid(pid,&status,0)==pid);
        assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL); }
    else { send_byte(gate[1]); assert(!pthread_join(worker,NULL)); }
    if (!early) assert(!pthread_create(&waiting,NULL,waiter,NULL));
    void *result; assert(!pthread_join(waiting,&result)); if (result) return 1;
    if (repair) { assert(!pthread_mutex_lock(&s->mutex)); assert(s->data==9);
        assert(!pthread_mutex_unlock(&s->mutex)); }
    else assert(pthread_mutex_lock(&s->mutex)==ENOTRECOVERABLE);
    assert(!pthread_mutex_destroy(&s->mutex));
    puts(repair?"repaired and reused":"unrepaired: ENOTRECOVERABLE"); return 0;
}
