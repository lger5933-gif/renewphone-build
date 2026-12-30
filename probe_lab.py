"""Synthetic 147 profile renewal over inherited socketpairs. No live devices."""
from lab import *
import plistlib,datetime,uuid
from concurrent.futures import ThreadPoolExecutor
def main():
    test()
    src=here/'Native'
    pl.Path('looplab.c').write_text('''#define rd_open unused_linux_open
#include "Loop.c"
#undef rd_open
rd_link *rd_open(uint16_t port){
    static int rounds[3]={0};
    int i=port==62078?0:port==1180?1:port==1280?2:-1;
    if(i<0 || rounds[i]>=2)return NULL;
    const char *names[]={"LAB_A","LAB_B","LAB_C","LAB_D","LAB_E","LAB_F"};
    const char *name=names[i+3*rounds[i]++];
    if(!name || !getenv(name))return NULL;
    rd_link *s=calloc(1,sizeof(*s));s->fd=atoi(getenv(name));s->limit=now()+20;return s;
}''')
    trust=pl.Path('lab.c').read_text()
    pl.Path('lab.c').write_text(re.sub(r'wwdr\[\]="[a-f0-9]+"','wwdr[]="'+hashlib.sha256(file('anchor.der')).hexdigest()+'"',trust))
    for code in ('lab.c','looplab.c'):
        run('cc','-I'+str(src),'-I'+str(src/'include'),'-c',code)
    pl.Path("main.swift").write_text('''import Foundation
import Glibc
let here=URL(fileURLWithPath:FileManager.default.currentDirectoryPath)
do{
    let pairing=try Data(contentsOf:here.appendingPathComponent("lab.plist"))
    let trust=try AppleTrust(dir:here)
    let bytes=try Data(contentsOf:here.appendingPathComponent("candidate"))
    let plan=try Probe.prepareRenewal(pairing:pairing,cms:bytes,trust:trust)
    precondition(plan.before.records.count==14 && plan.before.consistent && plan.before.installedExpiry==nil)
    print("preview")
    fflush(stdout)
    try Probe.addRenewal(pairing:pairing,cms:bytes,trust:trust,plan:plan,
        permit:InstallPermit(afterUserAuthentication:true))
    print("verified")
}catch let issue as SessionIssue {print(issue)}catch let stop as Stop {print(stop)}catch{print("unexpected")}
''')
    sp.run(['swiftc','-import-objc-header',src/'include/Guard.h',*sorted((here/'Core').glob('*.swift')),'main.swift',
            'lab.o','looplab.o','-lssl','-lcrypto','-o','exercise'],check=True)
    run('openssl','req','-new','-newkey','rsa:2048','-nodes','-subj','/OU=ABCDE12345/CN=LabDeveloper','-out','dev.csr','-keyout','dev.key')
    pl.Path('ext').write_text('extendedKeyUsage=codeSigning\nbasicConstraints=CA:FALSE\n')
    run('openssl','x509','-req','-in','dev.csr','-CA','anchor.crt','-CAkey','anchor.key','-CAcreateserial','-days','1',
        '-outform','DER','-out','dev.der','-extfile','ext')
    for n,m in [('AppleRoot','anchor'),('wwdr','anchor'),('AppleRootG3','other')]:
        pl.Path(n+'.cer').write_bytes(file(m+'.der'))
    pair=dict(HostID="SAMPLE01-"+uuid.uuid4().hex[:18],SystemBUID="SAMPLE02-"+uuid.uuid4().hex[:19],DeviceCertificate=file('phone.crt'),
              HostCertificate=file('host.crt'),HostPrivateKey=file('host.key'))
    pl.Path("lab.plist").write_bytes(plistlib.dumps(pair))
    team='ABCDE12345';bundle='com.lgerkino.app.'+team;device='12345678-1234567890abcdef'
    ent={'com.apple.developer.team-identifier':team,'application-identifier':team+'.'+bundle,'get-task-allow':True}
    ent.update({'com.apple.security.application-groups':['group.test'],'keychain-access-groups':[team+'.'+bundle]})
    app=dict(CFBundleIdentifier=bundle,CFBundleVersion='147',CFBundleShortVersionString='2.7.147',
             ProfileValidated=True,TeamIdentifier=team,Entitlements=ent)
    records=[]
    for i in range(15):
        t=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)-datetime.timedelta(hours=15-i)
        p=dict(TeamIdentifier=[team],ApplicationIdentifierPrefix=[team],Entitlements={**ent,'keychain-access-groups':[team+'.*']},
            LocalProvision=True,Platform=['iOS','xrOS','visionOS'],CreationDate=t,ExpirationDate=t+datetime.timedelta(days=7),
            UUID=str(uuid.uuid4()),ProvisionedDevices=[device],DeveloperCertificates=[file('dev.der')])
        pl.Path('body').write_bytes(plistlib.dumps(p))
        run('openssl','cms','-sign','-binary','-nodetach','-in','body','-signer','sign.crt','-inkey','sign.key','-outform','DER','-out','cms')
        records.append(file('cms'))
    candidate=records.pop()
    pl.Path("candidate").write_bytes(candidate)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain('phone.crt','phone.key');ctx.load_verify_locations('host.crt');ctx.verify_mode=ssl.CERT_REQUIRED
    def recv(s,n):
        b=b''
        while len(b)<n:
            d=s.recv(n-len(b))
            if not d: raise EOFError()
            b+=d
        return b
    def nextrow(s):
        n,=struct.unpack('>I',recv(s,4));assert 0<n<65536
        return plistlib.loads(recv(s,n))
    def send(s,o):
        d=plistlib.dumps(o)
        s.sendall(struct.pack('>I',len(d))+d)
    def serve(ch,s):
        post=ch in "DEF"
        ch="ABCDEF"["ABCDEF".index(ch)%3]
        s.settimeout(12)
        try:
            if ch=='A':
                q=nextrow(s);assert q['Request']=='StartSession' and q['HostID']==pair['HostID']
                if mode=='earlyClose':return
                if mode in ('InvalidHostID','PasswordProtected','privateUnknown'):
                    send(s,{'Error':mode})
                    return
                send(s,{'EnableSessionSSL':True,'SessionID':'lab'})
            channel = s if ch=='B' and mode=='lookup' else ctx.wrap_socket(s,server_side=True)
            with channel as sock:
                copies=0;lookups=0
                while True:
                    q=nextrow(sock)
                    if ch=='A':
                        if q['Request']=='GetValue':
                            v={'ProductType':'iPhone17,1','ProductVersion':'27.3','UniqueDeviceID':device}[q['Key']]
                            send(sock,dict(Value=v))
                        else:
                            assert q['Request']=='StartService' and 'EscrowBag' not in q
                            port={'com.apple.mobile.installation_proxy':1180,'com.apple.misagent':1280}[q['Service']]
                            row=dict(Port=port,EnableServiceSSL=True)
                            if (mode=='lookup' and port==1180) or (mode=='noProfileTLS' and port==1280):
                                del row['EnableServiceSSL']
                            if mode=='negative' and port==1180:row['EnableServiceSSL']=False
                            send(sock,row)
                    if ch=='B':
                        assert q['Command']=='Lookup' and q['ClientOptions']['ApplicationType']=='User'
                        if 'BundleIDs' not in q['ClientOptions']:row={'CFBundleIdentifier':bundle}
                        else:
                            lookups+=1;row=app.copy()
                            if post and lookups==2 and mode=='changed':row['CFBundleVersion']='999'
                        send(sock,dict(LookupResult={bundle:row}))
                    if ch=='C':
                        if q.get('MessageType')=='Install':
                            assert post and copies==4 and not writes
                            assert q==dict(MessageType='Install',ProfileType='Provisioning',Profile=candidate)
                            writes.append(1)
                            if mode=='lost':return
                            send(sock,dict(Status=0))
                            continue
                        copies+=1
                        assert q==dict(MessageType='CopyAll',ProfileType='Provisioning')
                        if mode=='disconnect':return
                        blobs=records
                        if post and writes:
                            if mode!='missing':blobs=records+[candidate]
                            if mode=='removed':blobs=blobs[1:]
                        if mode=='empty':blobs=[]
                        if mode=='partial' and copies==2:blobs=records[:-1]
                        if mode=='badcms':blobs=[records[0][:-1]+bytes([records[0][-1]^1])]
                        send(sock,dict(Status=0,Payload=blobs))
        except (EOFError,ConnectionResetError,BrokenPipeError,ssl.SSLEOFError):pass
        finally:s.close()
    for mode,expected in [('InvalidHostID','rejectedHost'),('PasswordProtected','locked'),
                          ('privateUnknown','refused'),('earlyClose','disconnected'),('normal','preview|verified'),('lookup','preview|verified'),('negative','transport'),('noProfileTLS','transport'),
                          ('changed','preview|identity'),('empty','inventory'),('partial','readback'),
                          ('badcms','untrusted'),('disconnect','transport'),('lost','preview|mutationUnknown'),
                          ('missing','preview|mutationUnknown'),('removed','preview|mutationUnknown')]:
        writes=[]
        pairs=[socket.socketpair() for _ in range(6)]
        fds=[a.fileno() for a,b in pairs]
        with ThreadPoolExecutor(6) as pool:
            tasks=[pool.submit(serve,ch,b) for ch,(a,b) in zip('ABCDEF',pairs)]
            p=sp.Popen(['./exercise'],env={**os.environ,**{'LAB_'+ch:str(fd) for ch,fd in zip('ABCDEF',fds)}},
                       pass_fds=fds,stdout=sp.PIPE,restore_signals=False)  # Linux equivalent of Darwin SO_NOSIGPIPE
            for a,b in pairs:a.close()
            message=p.communicate(timeout=20)[0].decode().strip().replace('\n','|')
            for task in tasks:task.result()
            assert p.returncode==0 and message==expected,(mode,message,expected,p.returncode)
            assert len(writes)==int(mode in ('normal','lookup','lost','missing','removed'))
            print('Probe renewal',mode,message,len(writes),'write(s)')
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp);main()
