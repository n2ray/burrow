/* Does the ordinary guest have a kernel-supported handle to an anonymous
 * shared mapping created by its own child after fork? Read-only diagnostic. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

struct example { uintptr_t start; uint32_t cookie; };
int main(void) {
    int fds[2],status;
    assert(pipe(fds)==0);
    long page=sysconf(_SC_PAGESIZE); assert(page>0);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(fds[0]);
        assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL)); raise(SIGSTOP);
        uint32_t *p=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
        assert(p!=MAP_FAILED && getentropy(p,sizeof *p)==0);
        struct example example={(uintptr_t)p,*p};
        assert(write(fds[1],&example,sizeof example)==sizeof example);
        for (;;) pause();
    }
    close(fds[1]);
    assert(waitpid(child,&status,0)==child && WIFSTOPPED(status));
    assert(!ptrace(PTRACE_SETOPTIONS,child,NULL,(unsigned long)PTRACE_O_TRACEEXIT));
    assert(!ptrace(PTRACE_CONT,child,NULL,NULL));
    struct example example; assert(read(fds[0],&example,sizeof example)==sizeof example);
    close(fds[0]); assert(!kill(child,SIGKILL));
    assert(waitpid(child,&status,0)==child && WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_EXIT);
    char path[160]; snprintf(path,sizeof path,"/proc/%d/map_files/%lx-%lx",child,
                             (unsigned long)example.start,(unsigned long)example.start+page);
    int fd=open(path,O_RDONLY|O_CLOEXEC);
    int result=1;
    if(fd<0) printf("open own child's shared backing at exit: %s (%d)\n",strerror(errno),errno);
    else {
        const uint32_t *alias=mmap(NULL,page,PROT_READ,MAP_SHARED,fd,0);
        if(alias!=MAP_FAILED) {
            result=*alias!=example.cookie;
            printf("read-only backing alias: %s\n",result?"mismatch":"matched");
            munmap((void *)alias,page);
        } else perror("map backing");
        close(fd);
    }
    assert(!ptrace(PTRACE_CONT,child,NULL,NULL));
    assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    return result;
}
