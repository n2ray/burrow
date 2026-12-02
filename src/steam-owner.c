/* Read-only evidence for the guest lsof. An fd number, process name, source
 * port, or matching UID alone cannot establish ownership. Keep both actual
 * connected socket descriptions pinned while rechecking the owners. */
#include "steam-owner.h"

#define STEAM_ROOT "/home/xdesk/.local/share/Steam/steamrtarm64/"
#define PIDFD_OPEN 434
#define PIDFD_GETFD 438
#define MAX_ANCESTORS 16

struct owner {
    long pid, pin, fd;
    int socket;
    struct steam_tcp_endpoint ep;
};

static void drop(long fd) { if (fd >= 0) sys(NR_close,fd,0,0,0); }

static long procfile(long pid, const char *suffix, long flags) {
    char path[96]="/proc/";
    char *end=format_unsigned(path+6,(unsigned long)pid);
    if (copy(end,sizeof(path)-(end-path),suffix)<0) return -1;
    return sys(NR_openat,AT_FDCWD,path,flags|O_CLOEXEC,0);
}

static long read_proc(long pid,const char *suffix,char *buf,long size) {
    long fd=procfile(pid,suffix,O_RDONLY);
    if (fd<0) return -1;
    long n=sys(NR_read,fd,buf,size-1,0);
    drop(fd);
    if (n>0) buf[n]=0;
    return n;
}

static long real_parent(long pid) {
    char buf[1024];
    long n=read_proc(pid,"/stat",buf,sizeof(buf));
    for (long i=n-4;i>=0;i--) {
        if (buf[i]!=')' || buf[i+1]!=' ' || buf[i+3]!=' ') continue;
        const char *p=buf+i+4;
        return (long)parse_unsigned(&p);
    }
    return -1;
}

static int descended(long pid,long ancestor) {
    for (int i=0;i<MAX_ANCESTORS && pid>1;i++) {
        pid=real_parent(pid);
        if (pid==ancestor) return 1;
    }
    return 0;
}

static unsigned query_port(long self) {
    char buf[256];
    long n=read_proc(self,"/cmdline",buf,sizeof(buf));
    if (n<=0 || n>=(long)sizeof(buf)-1 || buf[n-1]) return 0;
    const char *p=buf,*end=buf+n;
    if (!(same(p,"/usr/bin/lsof") || same(p,"lsof"))) return 0;
    p+=length_of(p)+1;
    const char *const args[]={"-P","-F","upnR","-i"};
    for (unsigned i=0;i<sizeof(args)/sizeof(*args);i++) {
        if (p>=end || !same(p,args[i])) return 0;
        p+=length_of(p)+1;
    }
    const char prefix[]="TCP@127.0.0.1:";
    if (p>=end || !starts_with(p,prefix)) return 0;
    p+=sizeof(prefix)-1;
    if (*p<'1' || *p>'9' || end-p>6) return 0;
    unsigned long port=parse_unsigned(&p);
    return p==end-1 && !*p && port<=65535 ? (unsigned)port : 0;
}

struct executable { long fd; struct kstat st; char host[PATH_MAX]; };

static int pin_executable(const char *path,struct executable *e) {
    if (to_host(path,1,e->host,0)<0) return 0;
    e->fd=sys(NR_openat,AT_FDCWD,e->host,O_PATH|O_CLOEXEC,0);
    return e->fd>=0 && sys(NR_fstat,e->fd,&e->st,0,0)==0 && (e->st.mode&S_IFMT)==S_IFREG;
}

static unsigned long hex(const char **p) {
    unsigned long n=0;
    for (;;) {
        char c=**p;
        if (c>='0' && c<='9') n=n*16+(c-'0');
        else if (c>='a' && c<='f') n=n*16+(c-'a'+10);
        else return n;
        (*p)++;
    }
}

static int executable_line(const char *p,const struct kstat *id) {
    hex(&p);
    if (*p++!='-') return 0;
    hex(&p);
    if (!starts_with(p," r-xp ")) return 0;
    p+=6; hex(&p);
    if (*p++!=' ') return 0;
    unsigned long major=hex(&p);
    if (*p++!=':') return 0;
    unsigned long minor=hex(&p);
    if (*p++!=' ') return 0;
    while (*p==' ') p++;
    unsigned long inode=parse_unsigned(&p);
    uint64_t dev=((major&0xfff)<<8)|(minor&0xff)|((minor&~0xffUL)<<12)|((major&~0xfffUL)<<32);
    return inode==id->ino && dev==id->dev;
}

static int matching_image(long pid,const struct executable *e) {
    uint64_t session;
    char host[PATH_MAX];
    if (!robust_read(pid,(uintptr_t)&cfg.robust_gate_ino,&session,sizeof(session)) ||
        session!=cfg.robust_gate_ino ||
        !robust_read(pid,(uintptr_t)cfg.host_exe,host,sizeof(host)) ||
        memcmp(host,e->host,(size_t)length_of(e->host)+1)) return 0;
    long fd=procfile(pid,"/maps",O_RDONLY);
    if (fd<0) return 0;
    char buf[4096],line[192];
    unsigned used=0;
    int found=0;
    for (long n; !found && (n=sys(NR_read,fd,buf,sizeof(buf),0))>0;) {
        for (long i=0;i<n;i++) {
            if (buf[i]=='\n') {
                line[used]=0;
                if (executable_line(line,&e->st)) { found=1; break; }
                used=0;
            } else if (used+1<sizeof(line)) line[used++]=buf[i];
        }
    }
    drop(fd);
    return found;
}

struct inet_addr { uint16_t family,port; uint32_t ip; unsigned char tail[8]; };
static int describe(long fd,struct steam_tcp_endpoint *ep) {
    struct kstat st;
    struct inet_addr local,remote;
    unsigned n=sizeof(local), state_len=1, proto_len=sizeof(int);
    unsigned char state=0;
    int protocol=0;
    if (sys(NR_fstat,fd,&st,0,0)<0 || (st.mode&S_IFMT)!=0140000 ||
        sys6(NR_getsockopt,fd,1,38 /* SO_PROTOCOL */,(long)&protocol,(long)&proto_len,0)<0 || protocol!=6 ||
        sys6(NR_getsockopt,fd,6,11 /* TCP_INFO */,(long)&state,(long)&state_len,0)<0 || state!=1 ||
        sys(NR_getsockname,fd,&local,&n,0)<0 || n!=sizeof(local) || local.family!=AF_INET ||
        sys(NR_getpeername,fd,&remote,&n,0)<0 || n!=sizeof(remote) || remote.family!=AF_INET ||
        local.ip!=0x0100007f || remote.ip!=0x0100007f) return 0;
    *ep=(struct steam_tcp_endpoint){local.ip,remote.ip,st.uid,
        __builtin_bswap16(local.port),__builtin_bswap16(remote.port),st.ino};
    return 1;
}

struct dent { uint64_t ino; int64_t off; uint16_t len; unsigned char type; char name[]; };
/* Calls the visitor only for numeric entries. Any inconsistent enumeration rejects. */
static int enumerate(long dir,int (*visit)(long,void *),void *context) {
    char buf[4096] __attribute__((aligned(8)));
    long n;
    while ((n=sys(NR_getdents64,dir,buf,sizeof(buf),0))>0) {
        for (long i=0;i<n;) {
            struct dent *e=(void*)(buf+i);
            if (e->len<offsetof(struct dent,name)+2 || e->len>n-i) return 0;
            i+=e->len;
            const char *s=e->name;
            if (*s<'0' || *s>'9') continue;
            long id=(long)parse_unsigned(&s);
            if (!*s && !visit(id,context)) return 0;
        }
    }
    return n==0;
}

struct search {
    struct owner client,server;
    struct executable lsof,steam,helper;
    unsigned port;
};
struct fd_search { struct owner *out; unsigned wanted,other; int server; long dir,pin,pid; };
static int visit_fd(long number,void *context) {
    struct fd_search *s=context;
    char name[24], link[64];
    format_unsigned(name,number);
    long n=sys(NR_readlinkat,s->dir,name,link,sizeof(link)-1);
    if (n<=0 || n>=(long)sizeof(link)-1) return 1;
    link[n]=0;
    if (!starts_with(link,"socket:[")) return 1;
    const char *p=link+8;
    uint64_t inode=parse_unsigned(&p);
    if (!same(p,"]")) return 1;
    long fd=sys(PIDFD_GETFD,s->pin,number,0,0);
    if (fd<0) return 1;
    struct steam_tcp_endpoint ep;
    if (!describe(fd,&ep) || inode!=ep.inode ||
        (s->server ? ep.remote_port : ep.local_port)!=s->wanted ||
        (!s->server && ep.remote_port!=s->other)) { drop(fd);return 1; }
    if (s->out->socket>=0) {
        drop(fd);
        return s->pid==s->out->pid && ep.inode==s->out->ep.inode;
    }
    long pin=sys(NR_fcntl,s->pin,1030 /* F_DUPFD_CLOEXEC */,0,0);
    if (pin<0) { drop(fd); return 0; }
    *s->out=(struct owner){s->pid,pin,number,(int)fd,ep};
    return 1;
}

static int sockets(struct owner *out,long pid,long pin,unsigned port,unsigned other,int server) {
    long d=procfile(pid,"/fd",O_RDONLY|O_DIRECTORY);
    if (d<0) return 0;
    struct fd_search c={out,port,other,server,d,pin,pid};
    int ok=enumerate(d,visit_fd,&c);
    drop(d);
    return ok;
}

static int visit_process(long pid,void *context) {
    struct search *s=context;
    char name[32];
    /* comm is only a cheap prefilter. The installed ELF mapping and ancestry
     * are the identity tests; never open an unrelated process's sockets. */
    if (read_proc(pid,"/comm",name,sizeof(name))<=0 || !same(name,"steamwebhelper\n") ||
        !descended(pid,s->server.pid)) return 1;
    long pin=sys(PIDFD_OPEN,pid,0,0,0);
    if (pin<0) return 1;
    int ok=1;
    if (matching_image(pid,&s->helper))
        ok=sockets(&s->client,pid,pin,s->port,s->server.ep.local_port,0);
    drop(pin);
    return ok;
}

static int still_owns(const struct owner *o) {
    long fd=sys(PIDFD_GETFD,o->pin,o->fd,0,0);
    if (fd<0) return 0;
    struct steam_tcp_endpoint ep;
    int ok=describe(fd,&ep) && ep.inode==o->ep.inode &&
           ep.local_port==o->ep.local_port && ep.remote_port==o->ep.remote_port;
    drop(fd);
    return ok;
}

/* Only an explicitly instrumented build or a statistics-enabled launch emits
 * stage names. No socket numbers, process arguments, or session data are logged. */
static void trace_stage(const char *stage) {
#ifndef BURROW_STEAM_OWNER_DIAGNOSTICS
    if (!cfg.stats[0]) return;
#endif
    say("Steam socket verification: ",stage,0);
}

int steam_verified_pair(struct steam_tcp_endpoint endpoints[2]) {
    long self=sys(NR_getpid,0,0,0,0);
    unsigned port=query_port(self);
    if (!port || !cfg.robust || !cfg.robust_gate_ino || !same(cfg.exe,"/usr/bin/lsof")) {
        trace_stage("query syntax or session");
        return 0;
    }
    struct search s={.client={.pin=-1,.socket=-1},.server={.pin=-1,.socket=-1},
                     .lsof={.fd=-1},.steam={.fd=-1},.helper={.fd=-1},.port=port};
    int result=0;
    const char *stage="lsof and installed executable identity";
    if (!pin_executable("/usr/bin/lsof",&s.lsof) || !matching_image(self,&s.lsof) ||
        !pin_executable(STEAM_ROOT "steam",&s.steam) || !pin_executable(STEAM_ROOT "steamwebhelper",&s.helper)) goto done;
    stage="Steam ancestor";
    long ancestor=real_parent(self);
    for (int i=0;i<MAX_ANCESTORS && ancestor>1 && !matching_image(ancestor,&s.steam);i++)
        ancestor=real_parent(ancestor);
    if (ancestor<=1 || !matching_image(ancestor,&s.steam)) goto done;
    stage="Steam pidfd";
    long pin=sys(PIDFD_OPEN,ancestor,0,0,0);
    if (pin<0) goto done;
    stage="established server endpoint";
    int ok=sockets(&s.server,ancestor,pin,port,0,1);
    drop(pin);
    if (!ok || s.server.socket<0) goto done;
    stage="helper discovery";
    long dir=sys(NR_openat,AT_FDCWD,"/proc",O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
    if (dir<0) goto done;
    ok=enumerate(dir,visit_process,&s);
    drop(dir);
    if (!ok || s.client.socket<0) goto done;
    stage="final owner and socket recheck";
    if (s.server.ep.inode==s.client.ep.inode ||
        !descended(self,ancestor) || !descended(s.client.pid,ancestor) ||
        !matching_image(s.server.pid,&s.steam) || !matching_image(s.client.pid,&s.helper) ||
        !still_owns(&s.client) || !still_owns(&s.server)) goto done;
    endpoints[0]=s.client.ep; endpoints[1]=s.server.ep;
    result=1;
    stage="verified";
done:
    trace_stage(stage);
    drop(s.client.socket);drop(s.client.pin);drop(s.server.socket);drop(s.server.pin);
    drop(s.lsof.fd);drop(s.steam.fd);drop(s.helper.fd);
    return result;
}
