"""Module 1: network discovery + device identification + new-device (baseline) detection."""
import re
from . import db,nmaprun as nm
from .alerts import fire
def discover(t,os_scan=False):
    a=['-sn'] if not os_scan else ['-O','--osscan-guess','-T4']
    hs=nm.parse(nm.run(t,a));db.run('insert into scans(ts,kind,target,hosts) values(?,?,?,?)',(db.now(),'discovery',t,len(hs)));return save(hs)
def save(hs):
    new=[]
    for h in hs:
        o=db.q('select * from devices where ip=?',(h['ip'],))
        if not o:
            db.run('insert into devices values(?,?,?,?,?,?,?,0)',(h['ip'],h['mac'],h['vendor'],h['host'],h['os'],db.now(),db.now()));new.append(h);db.chg(h['ip'],'DEVICE_NEW',f"{h['mac']} {h['vendor']}")
        else:db.run('update devices set last=?,mac=coalesce(nullif(?,\'\'),mac),vendor=coalesce(nullif(?,\'\'),vendor),host=coalesce(nullif(?,\'\'),host),os=coalesce(nullif(?,\'\'),os) where ip=?',(db.now(),h['mac'],h['vendor'],h['host'],h['os'],h['ip']))
    base=db.q('select count(*) n from devices where known=1')[0]['n']
    if base:                                   # baseline exists -> unknown devices are alertable
        for h in new:fire('Medium','NEW_DEVICE',h['ip'],f"Unknown device appeared: {h['ip']} {h['mac']} {h['vendor']}",'T1200')
    return hs
def set_baseline():db.run('update devices set known=1')
def kind(d):
    """crude device-type guess from vendor/OS text"""
    s=f"{d.get('vendor','')} {d.get('os','')}".lower()
    for k,v in [('windows','Windows host'),('linux','Linux host'),('cisco|tp-link|netgear|d-link|ubiquiti|mikrotik','Network device'),('vmware|virtualbox|pcs systemtechnik|qemu','Virtual machine'),('apple','Apple device'),('raspberry','Raspberry Pi')]:
        if re.search(k,s):return v
    return 'Unknown'
