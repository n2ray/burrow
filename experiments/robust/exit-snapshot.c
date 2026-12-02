/* Test only a cooperating fork child and one fixed private fixture. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <linux/futex.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <time.h>
#include <sys/syscall.h>
#include <sys/mman.h>

enum phase { HELD, INSERTING, REMOVING };
struct entry { struct robust_list link; int owner; };
struct fixture { struct robust_list_head head; struct entry anchor; unsigned cookie; };
static struct fixture local;
/* Only this predeclared test mapping can be changed. Never dereference a
 * remote pointer or use a child-provided address as a write destination. */
struct test_shared { struct robust_list link; _Atomic unsigned owner; int data; };
static struct test_shared *shared;
static _Atomic unsigned staging;
static int waiter_result;
_Static_assert(offsetof(struct entry,owner)==offsetof(struct test_shared,owner),"futex offset");

static void populate(enum phase phase, int owner, unsigned cookie) {
    local.head.futex_offset = offsetof(struct entry,owner);
    local.head.list.next = &local.anchor.link;
    local.anchor.link.next = &local.head.list;
    local.head.list_op_pending = &shared->link;
    local.anchor.owner = owner;
    if (phase != INSERTING) {
        local.head.list.next = &shared->link;
        local.head.list_op_pending = NULL;
    }
    if (phase == REMOVING) {
        local.head.list_op_pending = &shared->link;
        local.head.list.next = &local.anchor.link;
    }
    local.cookie = cookie;
}

static int take_and_repair(void) {
    unsigned word=atomic_load(&shared->owner);
    if (!(word & FUTEX_OWNER_DIED) || (word & FUTEX_TID_MASK)) return 1;
    if (!atomic_compare_exchange_strong(&shared->owner,&word,(unsigned)syscall(SYS_gettid))) return 2;
    if (shared->data!=7) return 3;
    shared->data=9;
    atomic_store(&shared->owner,0);
    return 0;
}
static void *waiter(void *unused) {
    (void)unused;
    struct timespec timeout={2,0};
    if (syscall(SYS_futex,&staging,FUTEX_WAIT,0,&timeout,NULL,0)!=0) waiter_result=errno;
    else waiter_result=take_and_repair();
    return NULL;
}
static int trial(enum phase phase, bool queued) {
    atomic_store(&shared->owner,0); shared->data=0; waiter_result=-1;
    pthread_t waiting;
    int syncfd[2], status;
    assert(pipe(syncfd)==0);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(syncfd[0]);
        if (ptrace(PTRACE_TRACEME,0,NULL,NULL)<0) { perror("child trace opt-in"); _exit(2); }
        raise(SIGSTOP);
        unsigned cookie;
        assert(getentropy(&cookie,sizeof cookie)==0);
        shared->link.next=&local.anchor.link;
        atomic_store(&shared->owner,(unsigned)getpid());
        shared->data=7;
        populate(phase,getpid(),cookie);
        assert(write(syncfd[1],&cookie,sizeof cookie)==sizeof cookie);
        for (;;) pause();
    }
    close(syncfd[1]);
    assert(waitpid(child,&status,0)==child);
    if (!WIFSTOPPED(status)) { close(syncfd[0]); return 2; }
    int failure=0, reads=0;
    if (ptrace(PTRACE_SETOPTIONS,child,NULL,(void *)(unsigned long)PTRACE_O_TRACEEXIT)<0) {
        perror("enable exit event"); failure=2;
    }
    unsigned cookie=0;
    if (!failure) {
        assert(ptrace(PTRACE_CONT,child,NULL,NULL)==0);
        assert(read(syncfd[0],&cookie,sizeof cookie)==sizeof cookie);
    }
    close(syncfd[0]);
    if (!failure && queued) {
        atomic_fetch_or(&shared->owner,FUTEX_WAITERS);
        assert(!pthread_create(&waiting,NULL,waiter,NULL));
        for (unsigned i=0;;i++) {
            long n=syscall(SYS_futex,&staging,FUTEX_CMP_REQUEUE,0,1,&shared->owner,0);
            if (n==1) break;
            assert(n==0 && i<500);
            nanosleep(&(struct timespec){0,1000000},NULL);
        }
    }
    assert(kill(child,SIGKILL)==0);
    for (;;) {
        assert(waitpid(child,&status,0)==child);
        if (!WIFSTOPPED(status)) break;
        if (!failure && (unsigned)status>>16==PTRACE_EVENT_EXIT) {
            struct fixture copy;
            struct iovec dst={&copy,sizeof copy}, src={&local,sizeof local};
            ssize_t size=process_vm_readv(child,&dst,1,&src,1,0);
            if (size<0) { perror("read child fixture at exit"); failure=3; }
            else if (size!=sizeof copy) { puts("incomplete exit snapshot"); failure=3; }
            else {
                populate(phase,child,cookie);
                if (memcmp(&copy,&local,sizeof copy)) { puts("stale or incorrect exit snapshot"); failure=4; }
                else {
                    reads++;
                    assert(copy.head.futex_offset==offsetof(struct test_shared,owner));
                    assert(copy.head.list.next==&shared->link || copy.head.list_op_pending==&shared->link);
                    unsigned word=atomic_load(&shared->owner);
                    assert((word & FUTEX_TID_MASK)==(unsigned)child);
                    unsigned dead=(word & FUTEX_WAITERS)|FUTEX_OWNER_DIED;
                    assert(atomic_compare_exchange_strong(&shared->owner,&word,dead));
                    if (dead & FUTEX_WAITERS)
                        assert(syscall(SYS_futex,&shared->owner,FUTEX_WAKE,1,NULL,NULL,0)==1);
                }
                memset(&local,0,sizeof local);
            }
        }
        if (ptrace(PTRACE_CONT,child,NULL,NULL)<0 && errno!=ESRCH) { perror("resume"); failure=5; }
    }
    if (!WIFSIGNALED(status) || WTERMSIG(status)!=SIGKILL || reads!=1) {
        fprintf(stderr,"final signal=%d verified exit reads=%d\n",WIFSIGNALED(status)?WTERMSIG(status):0,reads);
        return failure?failure:6;
    }
    if (queued) { assert(!pthread_join(waiting,NULL)); assert(waiter_result==0); }
    else assert(take_and_repair()==0);
    unsigned clean=0;
    assert(atomic_compare_exchange_strong(&shared->owner,&clean,(unsigned)syscall(SYS_gettid)));
    assert(shared->data==9); atomic_store(&shared->owner,0);
    return failure;
}
int main(void) {
    setbuf(stdout,NULL);
    alarm(45);
    shared=mmap(NULL,sizeof *shared,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(shared!=MAP_FAILED);
    for (int i=0;i<60;i++)
        for (int phase=0;phase<3;phase++) {
            int e=trial(phase,i%2);
            if(e) { fprintf(stderr,"trial=%d phase=%d failed=%d\n",i,phase,e); return e; }
        }
    puts("30 queued and 30 late recoveries per phase; confirmed repair and reuse");
}
