"""Run from anywhere:  python -m unittest discover -s tests   (or pytest)"""
import os,sys,tempfile,stat,subprocess,unittest
R=os.path.dirname(os.path.dirname(os.path.abspath(__file__)));sys.path.insert(0,R)
os.environ['NSAM_DB']=os.path.join(tempfile.mkdtemp(),'t.sqlite')
from nsam import db,scope,nmaprun,vuln,logs,scanner,discovery
from nsam.detect import Det
from nsam.alerts import fire
XML=os.path.join(R,'sample','lab_scan.xml')
def rd(p):
    with open(p) as f:return f.read()
def wr(p,s):
    with open(p,'w') as h:h.write(s)
def fake_nmap():
    """a fake `nmap` binary that prints the sample XML -> exercises the real subprocess path"""
    d=tempfile.mkdtemp();p=os.path.join(d,'nmap')
    with open(p,'w') as h:h.write(f'#!/bin/sh\ncat "{XML}"\n')
    os.chmod(p,os.stat(p).st_mode|stat.S_IEXEC);return d
class Base(unittest.TestCase):
    def setUp(s):db.reset()
    def det(s,**t):
        from nsam.config import T;o=[];return o,Det(emit=lambda *a:o.append(a[1]),t={**T,**t})
class Scope(Base):
    def test_scope(s):
        s.assertTrue(scope.ok('192.168.56.101'));s.assertFalse(scope.ok('8.8.8.8'));s.assertFalse(scope.ok('192.168.0.1'))
        s.assertTrue(scope.ok('192.168.56.0/25'));s.assertFalse(scope.ok('192.168.56.0/16'));s.assertFalse(scope.ok('garbage'))
        with s.assertRaises(scope.OutOfScope):scope.need('10.0.0.5')
    def test_nmap_blocked_out_of_scope(s):
        with s.assertRaises(scope.OutOfScope):nmaprun.run('8.8.8.8',['-sn'])
class Scan(Base):
    def test_parse(s):
        h=nmaprun.parse(rd(XML));s.assertEqual(len(h),4);s.assertEqual(h[0]['ip'],'192.168.56.101');s.assertTrue(any(p['port']==21 and p['ver']=='2.3.4' for p in h[0]['ports']))
    def test_integration_with_fake_nmap(s):
        old=os.environ['PATH'];os.environ['PATH']=fake_nmap()+os.pathsep+old
        try:
            s.assertEqual(len(discovery.discover('192.168.56.0/24')),4);hs=scanner.scan('192.168.56.101');s.assertGreater(len(db.q('select 1 from ports')),20)
            s.assertEqual(db.q('select count(*) n from scans')[0]['n'],2)
            with s.assertRaises(scope.OutOfScope):scanner.scan('8.8.8.8')       # guard still active with a working nmap
        finally:os.environ['PATH']=old
    def test_cli_blocks_out_of_scope(s):
        r=subprocess.run([sys.executable,'-m','nsam.main','scan','8.8.8.8'],cwd=R,capture_output=True,text=True,env={**os.environ,'PATH':fake_nmap()+os.pathsep+os.environ['PATH']})
        s.assertEqual(r.returncode,2);s.assertIn('BLOCKED',r.stdout)
    def test_scan_diff_and_resolve(s):
        hs=nmaprun.parse(rd(XML));scanner.save(hs);vuln.kb();s.assertIn('MISCONFIG-3389',{r['cve'] for r in db.q("select cve from vulns where status='open'")})
        h2=nmaprun.parse(rd(XML));h2[2]['ports']=[p for p in h2[2]['ports'] if p['port']!=3389];h2[3]['ports'].append(dict(port=8080,proto='tcp',state='open',svc='x',prod='',ver=''))
        scanner.save(h2,diff=True);vuln.kb()
        k={(r['ip'],r['kind']) for r in db.q('select * from changes')};s.assertIn(('192.168.56.103','PORT_CLOSED'),k);s.assertIn(('192.168.56.104','PORT_OPENED'),k);s.assertIn(('192.168.56.103','VULN_RESOLVED'),k)
        s.assertEqual(db.q("select status from vulns where cve='MISCONFIG-3389'")[0]['status'],'resolved');s.assertTrue(db.q("select 1 from alerts where rule='NEW_PORT_OPEN'"))
        scanner.save(hs,diff=True);vuln.kb();s.assertEqual(db.q("select status from vulns where cve='MISCONFIG-3389'")[0]['status'],'open')   # reopened
    def test_vuln_kb(s):
        scanner.save(nmaprun.parse(rd(XML)));vuln.kb()
        c={r['cve'] for r in db.q('select cve from vulns')};s.assertIn('CVE-2011-2523',c);s.assertIn('MISCONFIG-23',c)
        s.assertEqual(vuln.sev(9.8),'Critical');s.assertEqual(vuln.sev(5),'Medium');s.assertGreater(vuln.risk('192.168.56.101'),vuln.risk('192.168.56.102'))
    def test_watch_loop(s):
        from nsam import watch;old=os.environ['PATH'];os.environ['PATH']=fake_nmap()+os.pathsep+old;n=[]
        try:watch.loop('192.168.56.0/24',every=0,rounds=2,sleep=lambda x:n.append(x))
        finally:os.environ['PATH']=old
        s.assertEqual(len(n),1);s.assertEqual(db.q('select count(*) n from scans')[0]['n'],4)
class Detect(Base):
    def test_portscan_syn(s):
        o,d=s.det()
        for i in range(25):d.feed(dict(ts=i*.1,src='1.1.1.1',dst='x',proto='tcp',dport=i,flags='S'))
        s.assertIn('PORT_SCAN',o)
    def test_stealth_scans(s):
        for f in('F','','FPU'):
            o,d=s.det()
            for i in range(25):d.feed(dict(ts=i*.1,src='1.1.1.1',dst='x',proto='tcp',dport=i,flags=f))
            s.assertIn('PORT_SCAN',o,f)
    def test_slow_scan_but_not_duplicate(s):
        o,d=s.det()
        for i in range(45):d.feed(dict(ts=i*6,src='1.1.1.1',dst='x',proto='tcp',dport=i,flags='S'))
        s.assertIn('SLOW_PORT_SCAN',o);s.assertNotIn('PORT_SCAN',o)
    def test_fast_scan_tail_not_reported_as_slow(s):
        o,d=s.det()
        for i in range(60):d.feed(dict(ts=i*.1,src='1.1.1.1',dst='x',proto='tcp',dport=i,flags='S'))
        d.feed(dict(ts=100,src='1.1.1.1',dst='x',proto='tcp',dport=80,flags='S'));s.assertNotIn('SLOW_PORT_SCAN',o)
    def test_horizontal_sweep(s):
        o,d=s.det()
        for i in range(20):d.feed(dict(ts=i*.1,src='1.1.1.1',dst=f'10.0.0.{i}',proto='tcp',dport=22,flags='S'))
        s.assertIn('HOST_SWEEP',o);s.assertNotIn('PORT_SCAN',o)
    def test_normal_web_traffic_no_alert(s):
        o,d=s.det()
        for i in range(500):d.feed(dict(ts=i*.05,src='1.1.1.1',dst='x',proto='tcp',dport=443,flags='S'));d.feed(dict(ts=i*.05+.01,src='1.1.1.1',dst='x',proto='tcp',dport=443,flags='A'))
        s.assertEqual(o,[])
    def test_synflood_single(s):
        o,d=s.det()
        for i in range(300):d.feed(dict(ts=i*.01,src='2.2.2.2',dst='x',proto='tcp',dport=80,flags='S'))
        s.assertIn('SYN_FLOOD',o)
    def test_synflood_distributed(s):
        o,d=s.det()
        for i in range(300):d.feed(dict(ts=i*.01,src=f'9.9.9.{i%150}',dst='victim',proto='tcp',dport=80,flags='S'))
        s.assertIn('SYN_FLOOD_DISTRIBUTED',o);s.assertNotIn('SYN_FLOOD',o)
    def test_flash_crowd_with_handshakes_not_flagged(s):
        o,d=s.det()
        for i in range(300):
            d.feed(dict(ts=i*.01,src=f'9.9.9.{i%150}',dst='srv',proto='tcp',dport=80,flags='S'));d.feed(dict(ts=i*.01+.001,src=f'9.9.9.{i%150}',dst='srv',proto='tcp',dport=80,flags='A'))
        s.assertEqual(o,[])
    def test_arp_spoof_and_gateway(s):
        o,d=s.det();d.feed(dict(ts=1,proto='arp',src='192.168.56.1',mac='aa'));d.feed(dict(ts=2,proto='arp',src='192.168.56.1',mac='aa'));s.assertEqual(o,[]);d.feed(dict(ts=3,proto='arp',src='192.168.56.1',mac='bb'));s.assertIn('ARP_SPOOF',o)
    def test_arp_legit_change_is_only_low(s):
        got=[];d=Det(emit=lambda *a:got.append(a[:2]));d.feed(dict(ts=1,proto='arp',src='10.0.0.5',mac='aa'));d.feed(dict(ts=5000,proto='arp',src='10.0.0.5',mac='bb'))
        s.assertEqual(got,[('Low','ARP_MAC_CHANGE')])
    def test_arp_dhcp_probe_ignored(s):
        o,d=s.det();d.feed(dict(ts=1,proto='arp',src='0.0.0.0',mac='aa'));d.feed(dict(ts=2,proto='arp',src='0.0.0.0',mac='bb'));s.assertEqual(o,[])
    def test_dns(s):
        o,d=s.det();d.feed(dict(ts=1,src='3.3.3.3',proto='dns',dns='aGVsbG93b3JsZGV4ZmlsdHJhdGlvbmRhdGFjaHVuazAwMDEyMzQ1Njc4OTA.evil.com'));s.assertIn('DNS_LONG_QUERY',o)
    def test_dns_cdn_and_readable_names_not_flagged(s):
        o,d=s.det()
        for q in['d1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3.cloudfront.net','www.example.com','internal-metrics-dashboard-service-prod.example.com']:d.feed(dict(ts=1,src='3.3.3.3',proto='dns',dns=q))
        s.assertEqual(o,[])
class Logs(Base):
    def test_parse(s):
        r=logs.p_auth('Nov 21 10:00:01 h sshd[1]: Failed password for invalid user bob from 9.9.9.9 port 22 ssh2',2026);s.assertEqual((r['ip'],r['user'],r['kind']),('9.9.9.9','bob','ssh_fail'))
        w=logs.p_web('1.2.3.4 - - [21/Nov/2026:10:00:00 +0000] "GET /a?id=1 UNION SELECT 1 HTTP/1.1" 200 5 "-" "Nikto"');s.assertEqual(w['kind'],'http_200')
    def test_ingest_idempotent(s):
        f=os.path.join(tempfile.mkdtemp(),'a.log');wr(f,'\n'.join(f'Nov 21 10:00:0{i} h sshd[1]: Failed password for root from 9.9.9.9 port 22 ssh2' for i in range(6))+'\n')
        s.assertEqual(logs.ingest(f,2026),6);s.assertEqual(logs.ingest(f,2026),0);s.assertEqual(db.q('select count(*) n from logs')[0]['n'],6)
    def _auth(s,fails,ok_gap):
        L=[f'Nov 21 10:00:{i:02d} h sshd[1]: Failed password for root from 9.9.9.9 port 22 ssh2' for i in range(fails)]
        t=fails+ok_gap;L.append(f'Nov 21 {10+t//3600}:{(t%3600)//60:02d}:{t%60:02d} h sshd[1]: Accepted password for root from 9.9.9.9 port 22 ssh2')
        f=os.path.join(tempfile.mkdtemp(),'a.log');wr(f,'\n'.join(L)+'\n');logs.ingest(f,2026);return {r['rule'] for r in db.q('select rule from alerts')} if logs.analyze() is not None else set()
    def test_success_soon_after_failures(s):s.assertIn('SUCCESS_AFTER_BRUTE',s._auth(8,10))
    def test_success_hours_later_not_flagged(s):s.assertNotIn('SUCCESS_AFTER_BRUTE',s._auth(8,7200))
class Misc(Base):
    def test_dedup(s):
        s.assertTrue(fire('High','R','1.1.1.1','x',quiet=True));s.assertFalse(fire('High','R','1.1.1.1','x',quiet=True));s.assertTrue(fire('High','R','2.2.2.2','x',quiet=True))
    def test_report(s):
        from nsam import demo,report;demo.run(quiet=True);f=report.build(os.path.join(tempfile.mkdtemp(),'r.html'));h=rd(f)
        for k in('CVE-2011-2523','PORT_SCAN','Remediation Tracking','PORT_CLOSED','SYN_FLOOD_DISTRIBUTED'):s.assertIn(k,h)
if __name__=='__main__':unittest.main()
