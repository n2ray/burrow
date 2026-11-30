/* Static AArch64 Linux ABI diagnostic. Uses only this test's own mapping. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <time.h>

struct test_lock { struct robust_list node; _Atomic unsigned word; int payload; };
static struct test_lock *lock;
static int ready[2], gate[2];
static void transfer(int fd, int send) {
    char value = 'x';
    assert((send ? write(fd, &value, 1) : read(fd, &value, 1)) == 1);
}
static _Thread_local struct robust_list_head head;
static void *owner(void *unused) {
    (void)unused;
    head.list.next = &head.list;
    head.futex_offset = offsetof(struct test_lock, word) - (long)offsetof(struct test_lock, node);
    struct robust_list_head *actual = NULL;
    size_t length = 0;
    int set = syscall(SYS_set_robust_list, &head, sizeof head) ? errno : 0;
    int get = syscall(SYS_get_robust_list, 0, &actual, &length) ? errno : 0;
    printf("set_errno=%d get_errno=%d registered=%d\n", set, get,
           !get && actual == &head && length == sizeof head);
    fflush(stdout);
    if (!set && !get) assert(actual == &head && length == sizeof head);
    head.list_op_pending = &lock->node;
    unsigned expected = 0;
    assert(atomic_compare_exchange_strong(&lock->word, &expected, (unsigned)syscall(SYS_gettid)));
    lock->node.next = &head.list;
    head.list.next = &lock->node;
    atomic_thread_fence(memory_order_seq_cst);
    head.list_op_pending = NULL;
    lock->payload = 7;
    transfer(ready[1],1); transfer(gate[0],0);
    return NULL;
}
static _Atomic unsigned staging;
static int waiter_status;
static int repair_status;
static int repair(void);

/* A positive REQUEUE count proves the waiter is on the lock's kernel queue
 * before the owner is allowed to exit. No scheduling delay stands in for it. */
static void *sleep_on_lock(void *unused) {
    (void)unused;
    struct timespec timeout = {2, 0};
    int rc = syscall(SYS_futex, &staging, FUTEX_WAIT, 0, &timeout, NULL, 0);
    waiter_status = rc == 0 ? 0 : errno;
    if (!waiter_status) repair_status = repair();
    return NULL;
}
static int repair(void) {
    unsigned state = atomic_load(&lock->word);
    if (!(state & FUTEX_OWNER_DIED) || (state & FUTEX_TID_MASK)) {
        puts("no recoverable owner-death state"); return 1;
    }
    unsigned self=(unsigned)syscall(SYS_gettid);
    assert(atomic_compare_exchange_strong(&lock->word,&state,self));
    assert(lock->payload==7); lock->payload=9;
    atomic_store(&lock->word,0);
    return 0;
}
static void verify_reuse(void) {
    unsigned self=(unsigned)syscall(SYS_gettid);
    unsigned state=0; assert(atomic_compare_exchange_strong(&lock->word,&state,self));
    assert(lock->payload==9); atomic_store(&lock->word,0);

}
int main(int argc, char **argv) {
    assert(argc == 2 || (argc == 3 && !strcmp(argv[2],"queued")));
    assert(!strcmp(argv[1],"thread") || !strcmp(argv[1],"kill"));
    int queued = argc == 3;
    int process = !strcmp(argv[1],"kill");
    alarm(6);
    lock = mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(lock != MAP_FAILED && pipe(ready)==0 && pipe(gate)==0);
    pthread_t thread; pid_t pid = 0;
    if (process) { pid=fork(); assert(pid>=0); if (!pid) { owner(NULL); _exit(4); } }
    else assert(pthread_create(&thread,NULL,owner,NULL)==0);
    transfer(ready[0],0);
    pthread_t waiting;
    if (queued) {
        atomic_fetch_or(&lock->word, FUTEX_WAITERS);
        assert(pthread_create(&waiting,NULL,sleep_on_lock,NULL)==0);
        int count;
        for (int i=0; ; i++) {
            count=syscall(SYS_futex,&staging,FUTEX_CMP_REQUEUE,0,1,&lock->word,0);
            if (count==1) break;
            if (count!=0 || i>=500) {
                fprintf(stderr,"cannot establish queued waiter: count=%d errno=%d\n",count,errno);
                return 2;
            }
            nanosleep(&(struct timespec){0,1000000},NULL);
        }
    }
    if (process) { int status; assert(kill(pid,SIGKILL)==0 && waitpid(pid,&status,0)==pid);
        assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL); }
    else { transfer(gate[1],1); assert(pthread_join(thread,NULL)==0); }
    if (queued) {
        assert(pthread_join(waiting,NULL)==0);
        printf("confirmed queued, wait result: %s\n",strerror(waiter_status));
        if (waiter_status) return 1;
    }
    if (queued ? repair_status : repair()) return 1;
    verify_reuse();
    puts("OWNER_DIED, repaired, reacquired"); return 0;
}
