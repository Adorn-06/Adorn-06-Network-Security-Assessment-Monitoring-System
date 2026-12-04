"""Module 6: log collection + analysis. Parses SSH auth.log and Apache/Nginx access logs into one schema,
then detects brute force, success-after-failures and web attack probes."""
import re,datetime as dt
from collections import defaultdict as D
from . import db
from .config import T
from .alerts import fire
AUTH=re.compile(r'^(\w{3})\s+(\d+)\s+([\d:]{8})\s+(\S+)\s+sshd\[\d+\]:\s+(Failed|Accepted) \w+ for (?:invalid user )?(\S+) from (\S+)')
WEB=re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\S+)(?: "[^"]*" "([^"]*)")?')
PAT={'SQLi':r"(union(\s|\+|%20)+select|or(\s|\+|%20)+1=1|sleep\(|information_schema|'--)",'XSS':r'(<script|%3cscript|onerror=|javascript:)','PathTraversal':r'(\.\./|%2e%2e%2f|/etc/passwd)','ScannerUA':r'(nikto|sqlmap|nmap|dirbuster|gobuster|wfuzz|masscan)','CmdInj':r'(;|%3b|\|)\s*(cat|ls|id|whoami|wget|curl)\b'}
MON={m:i+1 for i,m in enumerate('Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split())}
def p_auth(l,y=None):
    m=AUTH.match(l)
    if not m:return
    mo,d,t,h,k,u,ip=m.groups();y=y or dt.datetime.now().year
    ts=dt.datetime(y,MON[mo],int(d),*map(int,t.split(':'))).timestamp()
    return dict(ts=ts,src='auth',host=h,kind='ssh_fail' if k=='Failed' else 'ssh_ok',ip=ip,user=u,msg=l.strip()[:300])
def p_web(l):
    m=WEB.match(l)
    if not m:return
    ip,t,me,u,st,_,ua=m.groups();ts=dt.datetime.strptime(t.split()[0],'%d/%b/%Y:%H:%M:%S').timestamp()
    return dict(ts=ts,src='web',host='web',kind=f'http_{st}',ip=ip,user='',msg=f'{me} {u} {st} UA={ua or "-"}'[:300])
def ingest(f,y=None):
    n=0;rows=[]
    with open(f,errors='ignore') as fh:ls=fh.readlines()
    for l in ls:
        r=p_auth(l,y) or p_web(l)
        if r:rows.append((r['ts'],r['src'],r['host'],r['kind'],r['ip'],r['user'],r['msg']));n+=1
    b=len(db.q('select 1 from logs'));db.many('insert or ignore into logs(ts,src,host,kind,ip,user,msg) values(?,?,?,?,?,?,?)',rows)
    return len(db.q('select 1 from logs'))-b      # only NEW rows are counted; re-ingesting a file adds nothing
def analyze():
    out=[];W=T['brute_win'];N=T['brute_cnt']
    fl=D(list)
    for r in db.q("select * from logs where kind='ssh_fail' order by ts"):fl[r['ip']].append(r['ts'])
    for ip,ts in fl.items():                                     # sliding window brute-force check
        for i,x in enumerate(ts):
            n=sum(1 for y in ts[i:] if y-x<=W)
            if n>=N:out.append(fire('High','SSH_BRUTE_FORCE',ip,f'{n} failed SSH logins within {W}s from {ip}','T1110',x));break
        for o in db.q("select ts,user from logs where kind='ssh_ok' and ip=? order by ts",(ip,)):   # success must FOLLOW a burst closely
            b=[y for y in ts if 0<=o['ts']-y<=T['ok_win']]
            if len(b)>=N:out.append(fire('Critical','SUCCESS_AFTER_BRUTE',ip,f"Successful SSH login for '{o['user']}' within {T['ok_win']}s of {len(b)} failures - possible compromise",'T1110',o['ts']));break
    hits=D(set)
    for r in db.q("select * from logs where src='web'"):
        for k,rx in PAT.items():
            if re.search(rx,r['msg'],re.I):hits[(r['ip'],k)].add(r['msg'][:80])
    for (ip,k),v in hits.items():out.append(fire('High' if k in('SQLi','CmdInj','PathTraversal') else 'Medium',f'WEB_{k.upper()}',ip,f'{len(v)} {k} attempt(s), e.g. {sorted(v)[0]}','T1190'))
    e=D(int)
    for r in db.q("select ip from logs where kind in('http_404','http_403')"):e[r['ip']]+=1
    for ip,n in e.items():
        if n>=30:out.append(fire('Medium','WEB_ENUM',ip,f'{n} 403/404 responses (content discovery scan)','T1595.003'))
    return [x for x in out if x]
