"""Module 2: port scanning + service/version identification + change tracking between scans."""
from . import db,nmaprun as nm
from .alerts import fire
RISKY={21:'FTP',23:'Telnet',69:'TFTP',445:'SMB',3389:'RDP',5900:'VNC',512:'rexec',513:'rlogin',514:'rsh',1099:'Java RMI',3306:'MySQL',5432:'PostgreSQL',6667:'IRC'}
def scan(t,top=1000,extra=''):
    xs=nm.run(t,['-sV','-T4','--top-ports',str(top),'--open']+extra.split())
    hs=nm.parse(xs);db.run('insert into scans(ts,kind,target,hosts) values(?,?,?,?)',(db.now(),'ports',t,len(hs)));return save(hs,diff=True)
def save(hs,diff=False):
    """store open ports. diff=True (real scans) also records PORT_OPENED/PORT_CLOSED vs the previous scan,
    raises an alert for a NEW open port on a host we already knew, and drops closed ports so state stays current."""
    for h in hs:
        new={(p['port'],p['proto']):p for p in h['ports'] if p['state']=='open'}
        old={(r['port'],r['proto']) for r in db.q('select port,proto from ports where ip=?',(h['ip'],))}
        if diff:
            for k in sorted(set(new)-old):
                db.chg(h['ip'],'PORT_OPENED',f'{k[0]}/{k[1]} {new[k]["svc"]}')
                if old:fire('Medium' if k[0] not in RISKY else 'High','NEW_PORT_OPEN',h['ip'],f'New open port {k[0]}/{k[1]} ({new[k]["svc"]} {new[k]["prod"]}) since last scan','T1046')
            for k in sorted(old-set(new)):
                db.chg(h['ip'],'PORT_CLOSED',f'{k[0]}/{k[1]}');db.run('delete from ports where ip=? and port=? and proto=?',(h['ip'],k[0],k[1]))
        for k,p in new.items():db.run('insert or replace into ports values(?,?,?,?,?,?,?,?)',(h['ip'],p['port'],p['proto'],p['svc'],p['prod'],p['ver'],p['state'],db.now()))
    return hs
