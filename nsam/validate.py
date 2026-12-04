"""Detection validation: runs the simulated attacks and prints a TP/FN table + false-positive check on clean traffic.
python -m nsam.validate"""
import os,tempfile
os.environ.setdefault('NSAM_DB',os.path.join(tempfile.mkdtemp(),'v.sqlite'))
from . import db,demo
from .detect import Det
# (attack, rule, source/victim ip or None)
EXP=[('SYN port scan','PORT_SCAN','192.168.56.102'),('Xmas stealth scan (FIN+PSH+URG)','PORT_SCAN','192.168.56.150'),('Low-and-slow port scan','SLOW_PORT_SCAN','192.168.56.160'),
('Ping sweep','HOST_SWEEP',None),('SYN flood (single source)','SYN_FLOOD','192.168.56.250'),('SYN flood (distributed)','SYN_FLOOD_DISTRIBUTED','192.168.56.104'),
('ARP spoofing of gateway','ARP_SPOOF','192.168.56.1'),('DNS tunnelling','DNS_LONG_QUERY',None),('SSH brute force','SSH_BRUTE_FORCE',None),('Login success after brute force','SUCCESS_AFTER_BRUTE',None),
('SQL injection probe','WEB_SQLI',None),('Path traversal','WEB_PATHTRAVERSAL',None),('XSS probe','WEB_XSS',None),('Command injection','WEB_CMDINJ',None),('Scanner user-agent (Nikto)','WEB_SCANNERUA',None),
('Rogue/new device','NEW_DEVICE','192.168.56.77'),('New port opened since last scan','NEW_PORT_OPEN','192.168.56.104')]
def main():
    import io,contextlib
    with contextlib.redirect_stdout(io.StringIO()):demo.run()
    got={(r['rule'],r['ip']) for r in db.q('select rule,ip from alerts')};gr={r for r,_ in got};tp=0
    print(f"{'Simulated attack':38}{'Expected rule':24}Result");print('-'*76)
    for n,r,i in EXP:
        h=(r,i) in got if i else r in gr;tp+=h;print(f'{n:38}{r:24}{"DETECTED" if h else "MISSED"}')
    # false-positive check: normal-only traffic must raise nothing
    o=[];d=Det(emit=lambda *a:o.append(a[1]))
    for e in demo.events(0,clean=True):d.feed(e)
    print('-'*76);print(f'True positives: {tp}/{len(EXP)}  | Detection rate: {100*tp/len(EXP):.0f}%  | False positives on clean traffic: {len(o)}')
if __name__=='__main__':main()
