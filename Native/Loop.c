#include "Private.h"
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <errno.h>

struct rd_link {int fd; SSL_CTX *ctx; SSL *tls; X509 *device; time_t limit;};
void rd_close(rd_link *s){
    if(!s)return;
    SSL_free(s->tls);SSL_CTX_free(s->ctx);X509_free(s->device);
    if(s->fd>=0)close(s->fd);
    free(s);
}
static time_t now(void){
    struct timespec t={0};clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec;
}
// Address of the official WireGuard loopback configuration plus legacy tunnels.
int rd_supported_local(uint32_t addr) {
    return addr == inet_addr("10.7.0.10") || addr == inet_addr("10.7.0.0") ||
           addr == inet_addr("10.7.1.1") || addr == inet_addr("10.7.0.2");
}
unsigned rd_interface(void) {
#if defined(__APPLE__) && defined(IP_BOUND_IF)
    struct ifaddrs *list=NULL;
    unsigned index=0,found=0;
    if(getifaddrs(&list))return 0;
    for(struct ifaddrs *a=list;a;a=a->ifa_next){
        if(!a->ifa_addr||a->ifa_addr->sa_family!=AF_INET||!(a->ifa_flags&IFF_UP)||
          !(a->ifa_flags&IFF_POINTOPOINT)||strncmp(a->ifa_name,"utun",4))continue;
        if(!rd_supported_local(((struct sockaddr_in*)a->ifa_addr)->sin_addr.s_addr))continue;
        found++;index=if_nametoindex(a->ifa_name);
    }
    freeifaddrs(list);
    return found==1 ? index : 0;
#else
    return 0;
#endif
}
rd_link *rd_open(uint16_t port){
#if defined(__APPLE__) && defined(IP_BOUND_IF)
    if(!port)return NULL;
    unsigned index=rd_interface();
    if(!index){errno=ENETUNREACH;return NULL;}
    rd_link *s=calloc(1,sizeof(*s));if(!s)return NULL;
    s->fd=socket(AF_INET,SOCK_STREAM,0);s->limit=now()+45;
    int yes=1,err=0; socklen_t len=sizeof(err);
    struct timeval tv={5,0};
    struct sockaddr_in dst={.sin_len=sizeof(dst),.sin_family=AF_INET,.sin_port=htons(port)};
    dst.sin_addr.s_addr=inet_addr("10.7.0.1");
    if(s->fd<0||setsockopt(s->fd,IPPROTO_IP,IP_BOUND_IF,&index,sizeof(index))||
        setsockopt(s->fd,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof(yes))||
        setsockopt(s->fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv))||
        setsockopt(s->fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv))||
        fcntl(s->fd,F_SETFL,O_NONBLOCK)<0)goto fail;
    struct pollfd p={.fd=s->fd,.events=POLLOUT};
    if(connect(s->fd,(struct sockaddr*)&dst,sizeof(dst))<0){
        if(errno!=EINPROGRESS)goto fail;
        int ready=poll(&p,1,5000);
        if(ready==0){errno=ETIMEDOUT;goto fail;}
        if(ready<0||getsockopt(s->fd,SOL_SOCKET,SO_ERROR,&err,&len))goto fail;
        if(err){errno=err;goto fail;}
    }
    if(fcntl(s->fd,F_SETFL,0)<0)goto fail;
    return s;
fail: {
    int saved=errno;
    rd_close(s);
    errno=saved;
}
#endif
    return NULL;
}
int rd_probe_port(void){
    errno=0;
    rd_link *link=rd_open(62078);
    if(!link)return errno ? errno : EIO;
    rd_close(link);
    return 0;
}
// Explicit pairing trust: require the exact paired device leaf. OpenSSL itself
// still verifies possession during the TLS handshake. Never accept a new cert.
static int paired(X509_STORE_CTX *c,void *arg){
    X509 *peer=X509_STORE_CTX_get0_cert(c),*pin=arg;
    if(!peer||!pin||X509_cmp(pin,peer)!=0||X509_cmp_current_time(X509_get0_notBefore(peer))>=0||
       X509_cmp_current_time(X509_get0_notAfter(peer))<=0)return 0;
    unsigned char a[32],b[32];unsigned an=0,bn=0;
    return X509_digest(pin,EVP_sha256(),a,&an)&&X509_digest(peer,EVP_sha256(),b,&bn)&&
        an==32&&bn==32&&CRYPTO_memcmp(a,b,32)==0;
}
static int reject(char *p,int n,int rw,void *u){return 0;}
int rd_tls(rd_link *s,const uint8_t *d,size_t dn,const uint8_t *h,size_t hn,const uint8_t *k,size_t kn){
    if(!s||s->ctx||!dn||!hn||!kn||dn>32768||hn>32768||kn>32768)return 0;
    BIO *db=BIO_new_mem_buf(d,(int)dn),*hb=BIO_new_mem_buf(h,(int)hn),*kb=BIO_new_mem_buf(k,(int)kn);
    s->device=db?PEM_read_bio_X509(db,NULL,reject,NULL):NULL;
    X509 *host=hb?PEM_read_bio_X509(hb,NULL,reject,NULL):NULL;
    EVP_PKEY *key=kb?PEM_read_bio_PrivateKey(kb,NULL,reject,NULL):NULL;
    BIO_free(db);BIO_free(hb);BIO_free(kb);
    s->ctx=SSL_CTX_new(TLS_client_method());
    int ok=s->ctx&&host&&key&&s->device&&SSL_CTX_set_min_proto_version(s->ctx,TLS1_2_VERSION)&&
       SSL_CTX_use_certificate(s->ctx,host)==1&&SSL_CTX_use_PrivateKey(s->ctx,key)==1&&
       SSL_CTX_check_private_key(s->ctx)==1;
    EVP_PKEY_free(key); X509_free(host);
    if(!ok)return 0;
    SSL_CTX_set_verify(s->ctx,SSL_VERIFY_PEER,NULL);
    SSL_CTX_set_cert_verify_callback(s->ctx,paired,s->device);
    s->tls=SSL_new(s->ctx);
    return s->tls&&SSL_set_fd(s->tls,s->fd)==1&&SSL_connect(s->tls)==1&&
       SSL_get_verify_result(s->tls)==X509_V_OK;
}
static int transfer(rd_link *s,uint8_t *p,size_t n,int send){
    while(n && now()<s->limit){
        ssize_t rc=s->tls?(send?SSL_write(s->tls,p,(int)n):SSL_read(s->tls,p,(int)n)):
                          (send?write(s->fd,p,n):read(s->fd,p,n));
        if(rc<=0){
            if(!s->tls && rc==0)errno=ECONNRESET;
            return 0;
        }
        n-=rc;p+=rc;
    }
    if(n)errno=ETIMEDOUT;
    return n==0;
}
static int exchange(rd_link *s,const uint8_t *req,size_t n,uint8_t *out,size_t cap,size_t max_req){
    if(!s||!req||!n||n>max_req||!out||cap>8388608)return 0;
    uint32_t len=htonl((uint32_t)n);
    if(!transfer(s,(uint8_t*)&len,4,1)||!transfer(s,(uint8_t*)req,n,1)||
       !transfer(s,(uint8_t*)&len,4,0))return 0;
    len=ntohl(len);
    return len&&len<=cap&&transfer(s,out,len,0)?(int)len:0;
}

int rd_exchange(rd_link *s,const uint8_t *req,size_t n,uint8_t *out,size_t cap){
    errno=0;
    return exchange(s,req,n,out,cap,65536);
}
// Fixed typed misagent request. Only this command may exceed the ordinary
// 64 KiB request limit. No caller-controlled command/XML and no plaintext
// write: transport must already be authenticated to its exact paired leaf.
int rd_install_profile(rd_link *s,const uint8_t *cms,size_t n,uint8_t *out,size_t cap){
    if(!s||!s->tls||!SSL_is_init_finished(s->tls)||
       SSL_get_verify_result(s->tls)!=X509_V_OK||!cms||n==0||n>1048576||
       !out||cap==0||cap>65536)return 0;
    static const char prefix[]="<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
       "<plist version=\"1.0\"><dict><key>MessageType</key><string>Install</string>"
       "<key>ProfileType</key><string>Provisioning</string><key>Profile</key><data>";
    static const char suffix[]="</data></dict></plist>";
    size_t encoded=4*((n+2)/3);
    size_t len=sizeof(prefix)-1+encoded+sizeof(suffix)-1;
    uint8_t *req=malloc(len+1);
    if(!req)return 0;
    memcpy(req,prefix,sizeof(prefix)-1);
    int written=EVP_EncodeBlock(req+sizeof(prefix)-1,cms,(int)n);
    int answer=0;
    if(written==(int)encoded){
        memcpy(req+sizeof(prefix)-1+encoded,suffix,sizeof(suffix)-1);
        answer=exchange(s,req,len,out,cap,1400000);
    }
    free(req);
    return answer;
}
