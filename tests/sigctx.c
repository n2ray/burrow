/* Does a guest signal handler ever see a context that is not the guest's?
 * One thread loops on a syscall Burrow emulates, another signals it. */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

static volatile unsigned long total, foreign, last_pc, last_sp, last_x8;
static char *lo, *hi; /* the looping thread's stack */

static void on_usr1(int sig, siginfo_t* info, void* ctx) {
    ucontext_t* uc = ctx;
    unsigned long sp = uc->uc_mcontext.sp;
    total++;
    if (sp < (unsigned long) lo || sp >= (unsigned long) hi) {
        foreign++;
        last_pc = uc->uc_mcontext.pc, last_sp = sp;
        last_x8 = uc->uc_mcontext.regs[8];
    }
}

static volatile int stop;
static void* looper(void* arg) {
    char here;
    lo = &here - (1 << 20), hi = &here + 4096;
    while (!stop) {
        syscall(SYS_getuid); /* emulated by Burrow */
    }
    return 0;
}

int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_usr1, sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, 0);
    pthread_t t;
    pthread_create(&t, 0, looper, 0);
    usleep(100000);
    for (int i = 0; i < 20000; i++) {
        pthread_kill(t, SIGUSR1);
        usleep(50);
    }
    stop = 1;
    pthread_join(t, 0);
    printf("signals handled: %lu, with a context off the thread's stack: %lu\n", total, foreign);
    if (foreign) printf("last such context: pc=%#lx sp=%#lx x8=%lu\n", last_pc, last_sp, last_x8);
    return foreign != 0;
}
