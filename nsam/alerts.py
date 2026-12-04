"""Module 7: alert generation - severity, MITRE tag, de-duplication, channels (db/console/telegram/email)."""
import smtplib,requests
from email.message import EmailMessage
from . import db,config as C
DEDUP=300  # seconds: same (rule,ip) is suppressed inside this window
COL={'Critical':'\033[95m','High':'\033[91m','Medium':'\033[93m','Low':'\033[96m'}
def fire(sev,rule,ip,descr,mitre='',ts=None,quiet=False):
    ts=ts or db.now()
    if db.q('select 1 from alerts where rule=? and ip=? and ts>?',(rule,ip,ts-DEDUP)):return False
    ch=['db']
    db.run('insert into alerts(ts,sev,rule,ip,descr,mitre,ch) values(?,?,?,?,?,?,?)',(ts,sev,rule,ip,descr,mitre,''))
    if not quiet:print(f"{COL.get(sev,'')}[{sev.upper()}] {rule} {ip} - {descr} {('('+mitre+')') if mitre else ''}\033[0m");ch.append('console')
    m=f'[{sev}] {rule}\nHost: {ip}\n{descr}\nMITRE: {mitre}'
    if sev in('Critical','High') and not quiet:
        if C.TG_TOKEN and C.TG_CHAT:
            try:requests.post(f'https://api.telegram.org/bot{C.TG_TOKEN}/sendMessage',data={'chat_id':C.TG_CHAT,'text':m},timeout=10);ch.append('telegram')
            except Exception:pass
        if C.SMTP['host'] and C.SMTP['to']:
            try:
                e=EmailMessage();e['Subject']=f'NSAM {sev}: {rule}';e['From']=C.SMTP['user'];e['To']=C.SMTP['to'];e.set_content(m)
                s=smtplib.SMTP(C.SMTP['host'],C.SMTP['port'],timeout=10);s.starttls();s.login(C.SMTP['user'],C.SMTP['pw']);s.send_message(e);s.quit();ch.append('email')
            except Exception:pass
    db.run('update alerts set ch=? where id=(select max(id) from alerts)',(','.join(ch),))
    return True
