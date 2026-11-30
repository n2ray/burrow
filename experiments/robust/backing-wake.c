/* A supplied descriptor identifies a guest-owned shared page across different
 * virtual addresses. Check the futex queue, not just the contents of the page. */
#define _GNU_SOURCE
#include "held-mapping.h"
#include <assert.h>
#include <sys/stat.h>
#include <errno.h>
#include <linux/futex.h>
#include <fcntl.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct page { _Atomic unsigned word, staging; unsigned payload; };
static void descriptor(int socket, int *fd, int send_it) {
    char tag='f';
    struct iovec io={&tag,1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } ancillary={0};
    struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=sizeof ancillary.bytes};
    struct cmsghdr *h;
    if(send_it) {
        h=CMSG_FIRSTHDR(&msg);
        h->cmsg_level=SOL_SOCKET; h->cmsg_type=SCM_RIGHTS; h->cmsg_len=CMSG_LEN(sizeof(int));
        __builtin_memcpy(CMSG_DATA(h),fd,sizeof *fd);
        assert(sendmsg(socket,&msg,0)==1);
    } else {
        assert(recvmsg(socket,&msg,MSG_CMSG_CLOEXEC)==1 && !(msg.msg_flags&MSG_CTRUNC));
        h=CMSG_FIRSTHDR(&msg);
        assert(h && h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_RIGHTS && h->cmsg_len==CMSG_LEN(sizeof(int)));
        __builtin_memcpy(fd,CMSG_DATA(h),sizeof *fd);
    }
}
static void repair(struct page *p) {
    unsigned expected=atomic_load(&p->word);
    assert((expected & (FUTEX_OWNER_DIED|FUTEX_TID_MASK))==FUTEX_OWNER_DIED);
    assert(atomic_compare_exchange_strong(&p->word,&expected,(unsigned)syscall(SYS_gettid)));
    assert(p->payload==7); p->payload=9;
    atomic_store(&p->word,0);
}
static void trial(int queued) {
    int sock[2], status;
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,sock));
    pid_t owner=fork(); assert(owner>=0);
    if(!owner) {
        close(sock[0]);
        int fd=memfd_create("burrow-test-only",MFD_CLOEXEC|MFD_ALLOW_SEALING);
        assert(fd>=0 && !ftruncate(fd,4096));
        assert(!fcntl(fd,F_ADD_SEALS,F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL));
        struct page *p=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0); assert(p!=MAP_FAILED);
        p->payload=7; atomic_store(&p->word,(unsigned)getpid());
        descriptor(sock[1],&fd,1); for(;;) pause();
    }
    close(sock[1]); int fd; descriptor(sock[0],&fd,0); close(sock[0]);
    struct page *p=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0); assert(p!=MAP_FAILED);
    pid_t waiter=-1;
    if(queued) {
        atomic_fetch_or(&p->word,FUTEX_WAITERS);
        waiter=fork(); assert(waiter>=0);
        if(!waiter) {
            struct page *alias=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
            assert(alias!=MAP_FAILED && alias!=p); assert(!munmap(p,4096));
            struct timespec timeout={2,0};
            assert(syscall(SYS_futex,&alias->staging,FUTEX_WAIT,0,&timeout,NULL,0)==0);
            repair(alias); _exit(0);
        }
        for(int i=0;;i++) {
            int n=syscall(SYS_futex,&p->staging,FUTEX_CMP_REQUEUE,0,1,&p->word,0);
            if(n==1) break;
            assert(!n && i<500); nanosleep(&(struct timespec){0,1000000},NULL);
        }
    }
    assert(!kill(owner,SIGKILL) && waitpid(owner,&status,0)==owner);
    assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    struct stat st; assert(!fstat(fd,&st));
    int seals=fcntl(fd,F_GET_SEALS);
    assert(S_ISREG(st.st_mode) && st.st_size==4096 && seals>=0);
    assert((seals & (F_SEAL_GROW|F_SEAL_SHRINK))==(F_SEAL_GROW|F_SEAL_SHRINK));
    struct held_mapping live={.object=st.st_ino,.generation=2,.guest_start=0x10000,.size=4096,.alias=p};
    struct mapped_lock lock={live.object,live.generation,live.guest_start};
    struct mapped_lock bad[]={{lock.object,1,lock.address},{0,2,lock.address},
                              {lock.object,2,lock.address-4},{lock.object,2,UINTPTR_MAX},
                              {lock.object,2,lock.address+1},{lock.object,2,lock.address+4096}};
    uint32_t *wake_word=NULL;
    for(size_t i=0;i<sizeof bad/sizeof bad[0];i++)
        assert(mark_held_owner(&live,&bad[i],owner,&wake_word)==RECOVERY_SKIP && !wake_word);
    assert(mark_held_owner(&live,&lock,getpid(),&wake_word)==RECOVERY_SKIP && !wake_word);
    assert((atomic_load(&p->word)&FUTEX_TID_MASK)==(unsigned)owner);
    enum recovery_action action=mark_held_owner(&live,&lock,owner,&wake_word);
    assert(action==(queued?RECOVERY_WAKE:RECOVERY_MARKED));
    if(queued) {
        assert(syscall(SYS_futex,wake_word,FUTEX_WAKE,1,NULL,NULL,0)==1);
        assert(waitpid(waiter,&status,0)==waiter && WIFEXITED(status) && !WEXITSTATUS(status));
    } else repair(p);
    unsigned clean=0; assert(atomic_compare_exchange_strong(&p->word,&clean,(unsigned)getpid()));
    assert(p->payload==9); atomic_store(&p->word,0);
    munmap(p,4096); close(fd);
}
int main(void) {
    alarm(40);
    for(int i=0;i<30;i++) { trial(0); trial(1); }
    puts("guest-created backing: 30 queued and 30 late recoveries, verified reuse");
}
