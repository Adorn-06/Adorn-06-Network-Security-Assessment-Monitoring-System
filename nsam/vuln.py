"""Module 3: vulnerability assessment = service->CVE mapping (offline KB + NVD API) + NSE parsing + misconfig checks.
Findings are identification only (no exploitation). CVSS values are approximate - verify on nvd.nist.gov."""
import re,time,requests
from . import db,nmaprun as nm
from .config import NVD_KEY
from .scanner import RISKY
def sev(s):return 'Critical' if s>=9 else 'High' if s>=7 else 'Medium' if s>=4 else 'Low' if s>0 else 'Info'
# (regex on "product version", CVE, CVSS, description, remediation)
KB=[
(r'vsftpd 2\.3\.4','CVE-2011-2523',9.8,'vsftpd 2.3.4 shipped with a malicious backdoor (smiley-face trigger opens a root shell).','Upgrade vsftpd from a trusted source; verify package signatures.'),
(r'unreal ?ircd.*3\.2\.8\.1|ircd 3\.2\.8\.1','CVE-2010-2075',9.8,'UnrealIRCd 3.2.8.1 distributed with a backdoor in the source tarball.','Upgrade UnrealIRCd and verify release checksums.'),
(r'samba smbd 3\.0\.(20|2[0-5])','CVE-2007-2447',6.0,'Samba "username map script" command injection.','Upgrade Samba to a supported release; restrict SMB to trusted hosts.'),
(r'distcc','CVE-2004-2687',9.3,'distccd allows remote command execution when exposed without access control.','Disable distccd or restrict to trusted build hosts via --allow.'),
(r'proftpd 1\.3\.[0-2]','CVE-2010-4221',10.0,'ProFTPD (<1.3.3c) telnet IAC stack overflow.','Upgrade ProFTPD to a patched version.'),
(r'openssh 4\.|openssh 5\.|openssh 6\.|openssh 7\.[0-7]\b','CVE-2018-15473',5.3,'OpenSSH user enumeration via malformed auth packets (and many older flaws).','Upgrade OpenSSH; disable password auth and use keys.'),
(r'apache httpd 2\.2\.[0-9]\b|apache httpd 2\.2\.1[0-9]\b','CVE-2011-3192',7.8,'Apache 2.2.x Range-header denial of service ("Apache Killer").','Upgrade Apache httpd to a supported 2.4.x release.'),
]
MIS={23:('Cleartext Telnet service exposed',7.5,'Credentials and sessions travel unencrypted.','Disable Telnet; use SSH.'),
21:('FTP service exposed (cleartext)',5.3,'FTP sends credentials unencrypted; anonymous login is common.','Use SFTP/FTPS; disable anonymous access.'),
445:('SMB exposed',5.0,'SMB should not be reachable from untrusted segments.','Firewall SMB; disable SMBv1.'),
3389:('RDP exposed',6.5,'RDP is a frequent brute-force and exploit target.','Restrict via VPN/firewall; enable NLA and MFA.'),
5900:('VNC exposed',6.0,'VNC often has weak or no authentication.','Tunnel over SSH/VPN and set strong passwords.'),
3306:('Database port exposed (MySQL)',5.5,'Databases should only listen on internal/application networks.','Bind to localhost or firewall the port.'),
5432:('Database port exposed (PostgreSQL)',5.5,'Databases should only listen on internal/application networks.','Bind to localhost or firewall the port.'),
512:('r-services (rexec) exposed',8.0,'Legacy trust-based remote execution.','Disable r-services; use SSH.'),
513:('r-services (rlogin) exposed',8.0,'Legacy trust-based remote login.','Disable r-services; use SSH.'),
514:('r-services (rsh) exposed',8.0,'Legacy trust-based remote shell.','Disable r-services; use SSH.')}
def add(ip,p,s,cve,cv,d,fx,src):
    o=db.q('select status from vulns where ip=? and port=? and cve=?',(ip,p,cve))
    if not o:db.chg(ip,'VULN_NEW',f'{cve} on port {p}')
    elif o[0]['status']=='resolved':db.chg(ip,'VULN_REOPENED',f'{cve} on port {p}')
    db.run("insert into vulns(ip,port,svc,cve,cvss,sev,descr,fix,src,ts,status) values(?,?,?,?,?,?,?,?,?,?,'open') on conflict(ip,port,cve) do update set status='open',resolved=null,ts=excluded.ts,cvss=excluded.cvss,sev=excluded.sev",(ip,p,s,cve,cv,sev(cv),d,fx,src,db.now()))
def resolve(ip=None,seen=()):
    """mark kb/misconfig findings that are no longer present (patched or port closed) as resolved"""
    r=0
    for x in db.q("select * from vulns where status='open' and src in('kb','misconfig')"+(' and ip=?' if ip else ''),(ip,) if ip else ()):
        if (x['ip'],x['port'],x['cve']) not in seen:
            db.run("update vulns set status='resolved',resolved=? where id=?",(db.now(),x['id']));db.chg(x['ip'],'VULN_RESOLVED',f"{x['cve']} on port {x['port']}");r+=1
    return r
def kb(ip=None):
    n=0;seen=set()
    for r in db.q('select * from ports'+(' where ip=?' if ip else ''),(ip,) if ip else ()):
        t=f"{r['prod']} {r['ver']} {r['svc']}".lower()
        for rx,cve,cv,d,fx in KB:
            if re.search(rx,t):add(r['ip'],r['port'],r['svc'],cve,cv,d,fx,'kb');n+=1;seen.add((r['ip'],r['port'],cve))
        if r['port'] in MIS and r['port'] in RISKY:
            m=MIS[r['port']];add(r['ip'],r['port'],r['svc'],f"MISCONFIG-{r['port']}",m[1],f'{m[0]}: {m[2]}',m[3],'misconfig');n+=1;seen.add((r['ip'],r['port'],f"MISCONFIG-{r['port']}"))
    resolve(ip,seen)
    return n
def nvd(prod,ver):
    """optional live lookup (needs internet). Returns [(cve,cvss,desc)]"""
    h={'apiKey':NVD_KEY} if NVD_KEY else {}
    try:
        j=requests.get('https://services.nvd.nist.gov/rest/json/cves/2.0',params={'keywordSearch':f'{prod} {ver}','resultsPerPage':5},headers=h,timeout=20).json()
        o=[]
        for v in j.get('vulnerabilities',[]):
            c=v['cve'];m=c.get('metrics',{});s=0
            for k in ('cvssMetricV31','cvssMetricV30','cvssMetricV2'):
                if k in m:s=m[k][0]['cvssData']['baseScore'];break
            o.append((c['id'],s,c['descriptions'][0]['value'][:200]))
        time.sleep(0.7 if NVD_KEY else 6);return o
    except Exception:return []
def online(ip=None):
    n=0
    for r in db.q('select * from ports where prod!="" and ver!=""'+(' and ip=?' if ip else ''),(ip,) if ip else ()):
        for cve,cv,d in nvd(r['prod'],r['ver']):
            if cv:add(r['ip'],r['port'],r['svc'],cve,cv,d,'See NVD advisory for patch guidance.','nvd');n+=1
    return n
def nse(t):
    """run Nmap vuln scripts on an in-scope target and parse CVE lines"""
    n=0
    for h in nm.parse(nm.run(t,['-sV','--script','vuln,vulners','-T4','--open'])):
        for s in h['scripts']:
            for cve,sc in re.findall(r'(CVE-\d{4}-\d+)\s+(\d+\.\d)',s['out']):add(h['ip'],s['port'],'',cve,float(sc),f"Reported by NSE script {s['id']}",'Apply vendor patches; see NVD.','nse');n+=1
            if 'VULNERABLE' in s['out']:
                for cve in set(re.findall(r'CVE-\d{4}-\d+',s['out'])):add(h['ip'],s['port'],'',cve,7.0,f"NSE {s['id']} marked VULNERABLE",'Apply vendor patches; see NVD.','nse');n+=1
    return n
def risk(ip):
    """0-100 host risk score: worst CVSS + breadth + exposure + alert history"""
    v=db.q("select cvss from vulns where ip=? and status='open'",(ip,));p=db.q('select count(*) n from ports where ip=?',(ip,))[0]['n'];a=db.q('select count(*) n from alerts where ip=?',(ip,))[0]['n']
    mx=max([x['cvss'] for x in v],default=0)
    return round(min(100,mx*6+min(len(v),10)*2+min(p,20)*0.8+min(a,10)*1.5),1)
