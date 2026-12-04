"""Thin Nmap wrapper: runs nmap with XML output, parses with stdlib (no python-nmap needed)."""
import subprocess,shutil,xml.etree.ElementTree as E
from .scope import need
def run(t,args):
    need(t)
    if not shutil.which('nmap'):raise RuntimeError('nmap not installed (sudo apt install nmap)')
    return subprocess.run(['nmap',*args,'-oX','-',t],capture_output=True,text=True,timeout=1800).stdout
def parse(x):
    """-> list of host dicts from nmap XML text"""
    r=[]
    for h in E.fromstring(x).iter('host'):
        d=dict(ip='',mac='',vendor='',host='',os='',ports=[],scripts=[])
        for a in h.findall('address'):
            if a.get('addrtype')=='ipv4':d['ip']=a.get('addr')
            elif a.get('addrtype')=='mac':d['mac']=a.get('addr');d['vendor']=a.get('vendor','')
        n=h.find('hostnames/hostname');d['host']=n.get('name') if n is not None else ''
        o=h.find('os/osmatch');d['os']=o.get('name') if o is not None else ''
        for p in h.iter('port'):
            s=p.find('service');st=p.find('state')
            d['ports'].append(dict(port=int(p.get('portid')),proto=p.get('protocol'),state=st.get('state') if st is not None else '',
              svc=s.get('name','') if s is not None else '',prod=s.get('product','') if s is not None else '',ver=s.get('version','') if s is not None else ''))
            for sc in p.findall('script'):d['scripts'].append(dict(port=int(p.get('portid')),id=sc.get('id'),out=sc.get('output','')))
        if d['ip']:r.append(d)
    return r
