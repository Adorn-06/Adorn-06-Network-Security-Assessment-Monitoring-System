"""Module 9: security assessment report (HTML via Jinja2; PDF via WeasyPrint if installed, else print-to-PDF from browser)."""
import datetime as dt,html,base64,io
from jinja2 import Template
from . import db
from .config import SCOPE
from .vuln import risk
SEV=['Critical','High','Medium','Low','Info']
def chart(c):
    """severity bar chart -> base64 PNG (matplotlib optional)"""
    try:
        import matplotlib;matplotlib.use('Agg');import matplotlib.pyplot as p
        f,a=p.subplots(figsize=(5,2.4));k=[s for s in SEV if c.get(s)];a.barh(k,[c[s] for s in k],color=['#7b1fa2','#d32f2f','#f57c00','#fbc02d','#90a4ae'][:len(k)]);a.invert_yaxis();a.set_xlabel('Findings');f.tight_layout()
        b=io.BytesIO();f.savefig(b,format='png',dpi=110);return base64.b64encode(b.getvalue()).decode()
    except Exception:return ''
T=Template('''<!doctype html><html><head><meta charset="utf-8"><title>Security Assessment Report</title><style>
body{font-family:Segoe UI,Arial,sans-serif;max-width:980px;margin:30px auto;color:#222;line-height:1.5}h1{border-bottom:3px solid #1a237e;color:#1a237e}h2{color:#1a237e;margin-top:32px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:top}th{background:#e8eaf6}
.Critical{background:#7b1fa2;color:#fff}.High{background:#d32f2f;color:#fff}.Medium{background:#f57c00;color:#fff}.Low{background:#fbc02d}.Info{background:#cfd8dc}
.b{padding:2px 8px;border-radius:10px;font-weight:bold;font-size:12px}.box{background:#f5f5f5;padding:12px;border-left:4px solid #1a237e}</style></head><body>
<h1>Network Security Assessment Report</h1><p>Generated: {{ts}} &nbsp;|&nbsp; Authorized scope: <b>{{scope}}</b></p>
<h2>1. Executive Summary</h2><div class="box">{{summ}}</div>
{% if img %}<p><img src="data:image/png;base64,{{img}}"></p>{% endif %}
<table><tr>{% for s in sev %}<th>{{s}}</th>{% endfor %}<th>Total</th></tr><tr>{% for s in sev %}<td>{{c.get(s,0)}}</td>{% endfor %}<td>{{v|length}}</td></tr></table>
<h2>2. Scope &amp; Authorization</h2><p>Testing was restricted to the isolated lab range above under the signed Rules of Engagement (see ROE.md). All scanning tools refuse targets outside this range.</p>
<h2>3. Methodology</h2><ol><li>Network discovery (Nmap host discovery, MAC vendor lookup, OS fingerprinting)</li><li>Port and service/version scan (Nmap -sV)</li><li>Vulnerability identification: service-to-CVE mapping, NVD lookups, NSE scripts, misconfiguration checks (no exploitation performed)</li><li>Traffic monitoring and rule-based/ML detection (Scapy)</li><li>Log analysis (SSH, web server) and alert correlation</li></ol>
<h2>4. Discovered Devices ({{d|length}})</h2><table><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Hostname</th><th>OS</th><th>Open ports</th><th>Risk (0-100)</th></tr>
{% for x in d %}<tr><td>{{x.ip}}</td><td>{{x.mac}}</td><td>{{x.vendor}}</td><td>{{x.host}}</td><td>{{x.os}}</td><td>{{x.np}}</td><td><b>{{x.risk}}</b></td></tr>{% endfor %}</table>
<h2>5. Open Ports &amp; Services</h2><table><tr><th>Host</th><th>Port</th><th>Service</th><th>Product / Version</th></tr>
{% for x in p %}<tr><td>{{x.ip}}</td><td>{{x.port}}/{{x.proto}}</td><td>{{x.svc}}</td><td>{{x.prod}} {{x.ver}}</td></tr>{% endfor %}</table>
<h2>6. Vulnerability Findings</h2><table><tr><th>Severity</th><th>Host:Port</th><th>ID</th><th>CVSS</th><th>Description</th><th>Remediation</th></tr>
{% for x in v %}<tr><td><span class="b {{x.sev}}">{{x.sev}}</span></td><td>{{x.ip}}:{{x.port}}</td><td>{{x.cve}}</td><td>{{x.cvss}}</td><td>{{x.descr}}</td><td>{{x.fix}}</td></tr>{% endfor %}</table>
<p><small>CVSS values are approximate; verify against NVD before citing.</small></p>
<h2>7. Remediation Tracking &amp; Changes</h2><p><b>{{rs|length}}</b> previously reported finding(s) are now resolved.</p>
{% if rs %}<table><tr><th>Resolved</th><th>Host:Port</th><th>ID</th><th>Description</th></tr>{% for x in rs %}<tr><td>{{x.t}}</td><td>{{x.ip}}:{{x.port}}</td><td>{{x.cve}}</td><td>{{x.descr}}</td></tr>{% endfor %}</table>{% endif %}
<p>Change log (latest 100): new/removed devices, ports opened/closed, findings new/resolved.</p><table><tr><th>Time</th><th>Host</th><th>Change</th><th>Detail</th></tr>{% for x in ch %}<tr><td>{{x.t}}</td><td>{{x.ip}}</td><td>{{x.kind}}</td><td>{{x.detail}}</td></tr>{% endfor %}</table>
<h2>8. Security Alerts ({{a|length}})</h2><table><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Source</th><th>Details</th><th>MITRE ATT&amp;CK</th></tr>
{% for x in a %}<tr><td>{{x.t}}</td><td><span class="b {{x.sev}}">{{x.sev}}</span></td><td>{{x.rule}}</td><td>{{x.ip}}</td><td>{{x.descr}}</td><td>{{x.mitre}}</td></tr>{% endfor %}</table>
<h2>9. Recommendations</h2><ol>{% for r in rec %}<li>{{r}}</li>{% endfor %}</ol>
<h2>10. Conclusion</h2><p>The assessment identified {{v|length}} findings across {{d|length}} devices. Remediate Critical and High items first, re-scan to verify fixes, and keep monitoring enabled.</p></body></html>''')
def build(out='reports/report.html'):
    ts=lambda x:dt.datetime.fromtimestamp(x).strftime('%Y-%m-%d %H:%M:%S')
    v=db.q("select * from vulns where status='open' order by cvss desc");rs=db.q("select * from vulns where status='resolved' order by resolved desc");ch=db.q('select * from changes order by ts desc limit 100');al=db.q('select * from alerts order by ts desc');p=db.q('select * from ports order by ip,port')
    d=db.q('select * from devices order by ip')
    for x in d:x['np']=sum(1 for k in p if k['ip']==x['ip']);x['risk']=risk(x['ip'])
    for x in al+ch:x['t']=ts(x['ts'])
    for x in rs:x['t']=ts(x['resolved'])
    c={s:sum(1 for x in v if x['sev']==s) for s in SEV}
    top=max(d,key=lambda x:x['risk'],default=None)
    summ=f"{len(d)} devices, {len(p)} open services, {len(v)} vulnerabilities ({c['Critical']} Critical, {c['High']} High) and {len(al)} alerts were recorded."+(f" Highest-risk host: <b>{top['ip']}</b> (score {top['risk']})." if top else '')
    rec=['Patch or replace services with Critical/High findings (backdoored or end-of-life software must be removed).','Disable cleartext protocols (Telnet, FTP, r-services); use SSH/SFTP.','Restrict SMB, RDP, VNC and database ports with firewall rules.','Enforce SSH key auth, account lockout/fail2ban and strong passwords.','Place a WAF/input validation in front of web apps; review web logs for probes.','Maintain a device inventory baseline and alert on unknown devices.']
    h=T.render(ts=dt.datetime.now().strftime('%Y-%m-%d %H:%M'),scope=', '.join(SCOPE),summ=summ,img=chart(c),sev=SEV,c=c,v=v,d=d,p=p,a=al,rec=rec,rs=rs,ch=ch)
    with open(out,'w',encoding='utf-8') as f:f.write(h)
    try:
        from weasyprint import HTML;HTML(string=h).write_pdf(out.replace('.html','.pdf'));print('PDF written')
    except Exception:pass
    return out
