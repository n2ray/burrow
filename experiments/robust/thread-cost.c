/* Time a fixed pthread workload in our own child with and without lifecycle stops.
 * The parent never reads or changes the child's memory or registers. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { warmup=30, iterations=300, batches=8 };
struct sample { uint64_t create_ns, join_ns; };
static uint64_t now(void) {
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC,&ts)==0);
    return (uint64_t)ts.tv_sec*1000000000+ts.tv_nsec;
}
static void *empty(void *arg) { return arg; }
static void workload(int out,int traced) {
    if (traced) { assert(ptrace(PTRACE_TRACEME,0,0,0)==0); raise(SIGSTOP); }
    struct sample result={0};
    for (int i=-warmup;i<iterations;i++) {
        pthread_t t;
        uint64_t start=now();
        assert(!pthread_create(&t,NULL,empty,NULL));
        uint64_t created=now();
        assert(!pthread_join(t,NULL));
        uint64_t done=now();
        if (i>=0) { result.create_ns+=created-start; result.join_ns+=done-created; }
    }
    assert(write(out,&result,sizeof result)==sizeof result);
    _exit(0);
}
static struct sample run(int traced) {
    int fds[2],status; assert(pipe(fds)==0);
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) { close(fds[0]); workload(fds[1],traced); }
    close(fds[1]);
    unsigned clones=0,exits=0;
    if (traced) {
        assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status));
        assert(ptrace(PTRACE_SETOPTIONS,pid,NULL,(unsigned long)(PTRACE_O_TRACECLONE|PTRACE_O_TRACEEXIT))==0);
        assert(ptrace(PTRACE_CONT,pid,NULL,NULL)==0);
        for (;;) {
            pid_t tid=waitpid(-1,&status,__WALL);
            if(tid<0 && errno==EINTR) continue;
            if(tid<0 && errno==ECHILD) break;
            assert(tid>0);
            if(WIFEXITED(status)) { assert(WEXITSTATUS(status)==0); continue; }
            assert(WIFSTOPPED(status));
            unsigned event=(unsigned)status>>16;
            clones+=event==PTRACE_EVENT_CLONE; exits+=event==PTRACE_EVENT_EXIT;
            int sig=WSTOPSIG(status);
            /* Burrow uses SIGSYS for guest ABI handling; deliver it unchanged. */
            int deliver=(event || sig==SIGSTOP) ? 0 : sig;
            assert(ptrace(PTRACE_CONT,tid,NULL,(unsigned long)deliver)==0);
        }
        assert(clones==warmup+iterations && exits==clones+1);
    } else assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
    struct sample s; assert(read(fds[0],&s,sizeof s)==sizeof s); close(fds[0]); return s;
}
int main(void) {
    alarm(120); puts("batch,traced,create_us,join_us,pair_us");
    for(int b=0;b<batches;b++) for(int k=0;k<2;k++) {
        int traced=(b+k)%2;
        struct sample s=run(traced);
        double denom=1000.0*iterations;
        printf("%d,%d,%.2f,%.2f,%.2f\n",b,traced,s.create_ns/denom,s.join_ns/denom,(s.create_ns+s.join_ns)/denom);
        fflush(stdout);
    }
    return 0;
}
