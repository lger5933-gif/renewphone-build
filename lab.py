"""Linux only. Temporary synthetic certs, socketpair, no device or Apple calls."""
import os, pathlib as pl, tempfile, ctypes as c, subprocess as sp, ssl, socket, threading, hashlib, re, struct
here=pl.Path(__file__).resolve().parent
def run(*a):
    sp.run(a,check=True,stderr=sp.PIPE)
def file(n):return pl.Path(n).read_bytes()
def test():
    for n in ('host','phone','wrong','anchor','other'):
        run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=LAB-'+n,
            '-keyout',n+'.key','-out',n+'.crt')
    for n in ('anchor','other'):
        run('openssl','x509','-in',n+'.crt','-outform','DER','-out',n+'.der')
    run('openssl','req','-new','-newkey','rsa:2048','-nodes','-subj','/O=Lab/CN=LabSigner','-out','sign.csr','-keyout','sign.key')
    run('openssl','x509','-req','-in','sign.csr','-CA','anchor.crt','-CAkey','anchor.key','-CAcreateserial','-days','1','-out','sign.crt')
    pl.Path('body').write_bytes(b'lab-body')
    run('openssl','cms','-sign','-binary','-nodetach','-in','body','-signer','sign.crt','-inkey','sign.key','-outform','DER','-out','cms')
    src=here/'Native'
    pl.Path('pair.c').write_text('''#include "Loop.c"
rd_link *lablink(int fd){rd_link *p=calloc(1,sizeof(*p)); p->fd=fd;p->limit=now()+5;return p;}''')
    trust=(src/'Trust.c').read_text()
    for n,m in [('root1','anchor'),('root3','other')]:
        trust=re.sub(n+r'\[\]="[a-f0-9]+"',n+'[]="'+hashlib.sha256(file(m+'.der')).hexdigest()+'"',trust)
    pl.Path('lab.c').write_text(trust.replace('"Apple Inc."','"Lab"').replace('"Apple Provisioning Profile Signing"','"LabSigner"'))
    for code,dll in [(src/'Trust.c','prod'),('lab.c','test')]:
        run('cc','-I'+str(src),'-I'+str(src/'include'),'-shared','-fPIC',code,'pair.c','-o',dll+'.so','-lssl','-lcrypto')
    lib=c.CDLL('./prod.so');lab=c.CDLL('./test.so')
    def cms(lib,data):
        a,b=file('anchor.der'),file('other.der')
        out=c.create_string_buffer(len(data))
        f=lib.rd_profile;f.argtypes=[c.c_char_p,c.c_size_t]*4
        n=f(data,len(data),a,len(a),b,len(b),out,len(data))
        return out.raw[:n]
    body=file('cms')
    assert cms(lib,body)==b''
    assert cms(lab,body)==b'lab-body'
    assert cms(lab,body+b'x')==b''
    assert cms(lab,body.replace(b'lab-body',b'lab-fake'))==b''
    print("4 CMS checks passed (temporary lab pins only in second build)")
    lib.lablink.restype=c.c_void_p
    lib.rd_close.argtypes=[c.c_void_p]
    lib.rd_tls.argtypes=[c.c_void_p]+[c.c_char_p,c.c_size_t]*3
    lib.rd_exchange.argtypes=[c.c_void_p]+[c.c_char_p,c.c_size_t]*2
    for pin,expect in [('wrong',0),('phone',1)]:
        server,client=socket.socketpair()
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain('phone.crt','phone.key')
        ctx.load_verify_locations('host.crt');ctx.verify_mode=ssl.CERT_REQUIRED
        def listen():
            try:
                with ctx.wrap_socket(server,server_side=True) as sock:
                    assert sock.recv(4)==struct.pack('>I',4) and sock.recv(4)==b'ping'
                    sock.sendall(struct.pack('>I',4)+b'pong')
            except ssl.SSLError:
                if expect:raise
        t=threading.Thread(target=listen,daemon=True);t.start()
        s=lib.lablink(client.detach())
        d,h,k=file(pin+'.crt'),file('host.crt'),file('host.key')
        try:
            assert lib.rd_tls(s,d,len(d),h,len(h),k,len(k))==expect
            if expect:
                buf=c.create_string_buffer(20)
                assert lib.rd_exchange(s,b'ping',4,buf,20)==4 and buf.value==b'pong'
        finally:lib.rd_close(s)
        t.join(5);assert not t.is_alive()
    print("TLS wrong leaf rejected, pinned mutual TLS accepted, framed exchange passed")
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp);test()

