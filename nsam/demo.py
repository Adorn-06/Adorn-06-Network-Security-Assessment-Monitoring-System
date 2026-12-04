"""Demo mode: loads a sample Nmap scan and simulates attack traffic + logs so the whole pipeline
(detect -> alert -> dashboard -> report) can be shown with NO lab. Everything is synthetic."""
import random,time,datetime as dt,os
from . import db,discovery,scanner,vuln,nmaprun,logs,anomaly
from .detect import Det
from .monitor import Agg
K,M,W,U='192.168.56.102','192.168.56.101','192.168.56.103','192.168.56.104'   # attacker(Kali), Metasploitable, Win, Ubuntu
def events(t0,clean=False):
    r=random.Random(7);E=[];hs=[M,W,U,K]
    for s in range(300):                                    # 5 min of normal traffic
        for _ in range(r.randint(8,14)):
            a,b=r.sample(hs,2);pr=r.choice(['tcp','tcp','tcp','udp','dns','icmp'])
            E.append(dict(ts=t0+s+r.random(),src=a,dst=b,proto=pr,dport=r.choice([80,443,22,53]),flags=r.choice(['A','PA','S']) if pr=='tcp' else '',len=r.randint(60,900),dns='example.lab' if pr=='dns' else None))
    if clean:return sorted(E,key=lambda e:e['ts'])   # normal traffic only (for false-positive testing)
    for i in range(60):E.append(dict(ts=t0+100+i*0.1,src=K,dst=M,proto='tcp',dport=20+i*7,flags='S',len=60))        # port scan
    for i in range(400):E.append(dict(ts=t0+180+i*0.01,src='192.168.56.250',dst=M,proto='tcp',dport=80,flags='S',len=60)) # SYN flood
    for i in range(20):E.append(dict(ts=t0+130+i*0.2,src=K,dst=f'192.168.56.{i+10}',proto='icmp',len=64))               # ping sweep
    for i in range(30):E.append(dict(ts=t0+20+i*0.1,src='192.168.56.150',dst=M,proto='tcp',dport=1000+i*3,flags='FPU',len=60))       # Xmas stealth scan
    for i in range(45):E.append(dict(ts=t0+10+i*6,src='192.168.56.160',dst=M,proto='tcp',dport=2000+i,flags='S',len=60))              # slow scan (1 probe / 6 s)
    for i in range(300):E.append(dict(ts=t0+260+i*0.01,src=f'192.168.56.{100+i%120+0}',dst=U,proto='tcp',dport=80,flags='S',len=60))   # distributed SYN flood
    E+=[dict(ts=t0+200,proto='arp',src='192.168.56.1',mac='0a:00:27:00:00:01',len=42),dict(ts=t0+205,proto='arp',src='192.168.56.1',mac='0a:00:27:00:00:01',len=42),dict(ts=t0+240,proto='arp',src='192.168.56.1',mac='08:00:27:AA:02:02',len=42)]  # ARP spoof
    E.append(dict(ts=t0+250,src=W,dst='8.8.8.8',proto='dns',dns='aGVsbG93b3JsZGV4ZmlsdHJhdGlvbmRhdGFjaHVuazAwMDEyMzQ1Njc4OTA.evil-c2.example',len=120))   # DNS tunnel
    return sorted(E,key=lambda e:e['ts'])
def logfiles(n):
    now=dt.datetime.now()-dt.timedelta(minutes=10);L=[];t=now
    for u in ['root','admin','msfadmin','user','test','oracle','postgres','guest']:
        t+=dt.timedelta(seconds=3);L.append(f"{t:%b %e %H:%M:%S} metasploitable sshd[2101]: Failed password for invalid user {u} from {K} port 4{random.randint(1000,9999)} ssh2")
    t+=dt.timedelta(seconds=5);L.append(f"{t:%b %e %H:%M:%S} metasploitable sshd[2111]: Accepted password for msfadmin from {K} port 44444 ssh2")
    _wr(f'{n}/auth.log','\n'.join(L)+'\n')
    W_=[];t=now
    for u in ['/index.php','/login.php?id=1%20UNION%20SELECT%20user,password%20FROM%20users','/page.php?f=../../etc/passwd','/search?q=<script>alert(1)</script>','/ping?host=127.0.0.1;cat%20/etc/passwd']:
        t+=dt.timedelta(seconds=2);W_.append(f'{K} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "GET {u} HTTP/1.1" 200 512 "-" "Mozilla/5.0"')
    for i in range(40):t+=dt.timedelta(seconds=1);W_.append(f'{K} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "GET /{random.choice(["admin","backup","test","old","cgi-bin"])}{i} HTTP/1.1" 404 200 "-" "Nikto/2.5"')
    _wr(f'{n}/access.log','\n'.join(W_)+'\n')
def _rd(f):
    with open(f) as h:return h.read()
def _wr(f,s):
    with open(f,'w') as h:h.write(s)
def run(reset=True,quiet=False):
    if reset:db.reset()
    p=os.path.join(os.path.dirname(__file__),'..','sample');os.makedirs(p,exist_ok=True)
    hs=nmaprun.parse(_rd(os.path.join(p,'lab_scan.xml')))
    discovery.save(hs);discovery.set_baseline()                    # baseline = the 4 known devices
    scanner.save(hs);n=vuln.kb()
    r2=nmaprun.parse(_rd(os.path.join(p,'lab_scan.xml')))      # 2nd scan: Windows closed RDP (fixed), Ubuntu opened 8080 (new)
    r2[2]['ports']=[x for x in r2[2]['ports'] if x['port']!=3389];r2[3]['ports'].append(dict(port=8080,proto='tcp',state='open',svc='http-proxy',prod='',ver=''))
    scanner.save(r2,diff=True);vuln.kb()
    discovery.save([dict(ip='192.168.56.77',mac='DE:AD:BE:EF:00:77',vendor='Unknown',host='',os='',ports=[])])  # rogue device -> NEW_DEVICE alert
    t0=time.time()-310;d,a=Det(),Agg()
    for e in events(t0):a.add(e);d.feed(e)
    a.flush(time.time());logfiles(p);logs.ingest(f'{p}/auth.log');logs.ingest(f'{p}/access.log');logs.analyze();anomaly.run()
    return dict(devices=len(db.q('select 1 from devices')),ports=len(db.q('select 1 from ports')),vulns=n,alerts=len(db.q('select 1 from alerts')))
