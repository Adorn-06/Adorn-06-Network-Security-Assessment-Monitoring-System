"""NSAM command line.  python -m nsam.main <command>   (run 'python -m nsam.main -h')"""
import argparse,sys,subprocess,os
from . import db
def main():
    a=argparse.ArgumentParser(prog='nsam',description='Network Security Assessment & Monitoring (authorized lab use only)')
    s=a.add_subparsers(dest='c',required=True)
    s.add_parser('init');s.add_parser('demo');s.add_parser('baseline');s.add_parser('analyze-logs');s.add_parser('anomaly');s.add_parser('dashboard')
    for n in ['discover','scan','vuln','nse']:
        p=s.add_parser(n);p.add_argument('target',nargs='?',default=None)
    p=s.add_parser('watch');p.add_argument('target',nargs='?',default=None);p.add_argument('--every',type=int,default=300);p.add_argument('--rounds',type=int,default=0,help='0 = run until Ctrl+C')
    p=s.add_parser('monitor');p.add_argument('iface')
    p=s.add_parser('pcap');p.add_argument('file')
    p=s.add_parser('logs');p.add_argument('file')
    p=s.add_parser('report');p.add_argument('-o',default='reports/report.html')
    p=s.add_parser('os');p.add_argument('target')
    p=s.add_parser('nvd');p.add_argument('ip',nargs='?')
    x=a.parse_args()
    from .scope import OutOfScope
    from .config import SCOPE
    try:
        if x.c=='init':db.init();print('DB ready')
        elif x.c=='demo':
            from . import demo;print(demo.run());print('Now: python -m nsam.main report   |   python -m nsam.main dashboard')
        elif x.c=='baseline':
            from . import discovery;discovery.set_baseline();print('Baseline saved: current devices marked as known')
        elif x.c=='discover':
            from . import discovery;t=x.target or SCOPE[0];print(f'{len(discovery.discover(t))} hosts up')
        elif x.c=='os':
            from . import discovery;print(f'{len(discovery.discover(x.target,True))} hosts fingerprinted')
        elif x.c=='scan':
            from . import scanner;t=x.target or SCOPE[0];print(sum(len(h["ports"]) for h in scanner.scan(t)),'open ports found')
        elif x.c=='vuln':
            from . import vuln;print(vuln.kb(x.target),'findings from knowledge base + misconfig checks')
        elif x.c=='nvd':
            from . import vuln;print(vuln.online(x.ip),'findings from NVD')
        elif x.c=='nse':
            from . import vuln;print(vuln.nse(x.target or SCOPE[0]),'findings from NSE scripts')
        elif x.c=='watch':
            from . import watch;watch.loop(x.target or SCOPE[0],x.every,x.rounds)
        elif x.c=='monitor':
            from . import monitor;monitor.live(x.iface)
        elif x.c=='pcap':
            from . import monitor;monitor.pcap(x.file)
        elif x.c=='logs':
            from . import logs;print(logs.ingest(x.file),'log lines ingested')
        elif x.c=='analyze-logs':
            from . import logs;print(len(logs.analyze()),'new log alerts')
        elif x.c=='anomaly':
            from . import anomaly;print(len(anomaly.run()),'anomalous intervals')
        elif x.c=='report':
            from . import report;os.makedirs('reports',exist_ok=True);print('Report:',report.build(x.o))
        elif x.c=='dashboard':
            subprocess.run([sys.executable,'-m','streamlit','run',os.path.join(os.path.dirname(__file__),'dashboard.py')])
    except OutOfScope as e:print('BLOCKED:',e);sys.exit(2)
    except RuntimeError as e:print('ERROR:',e);sys.exit(1)
if __name__=='__main__':main()
