"""Module 4: traffic monitoring. Scapy live sniff or offline .pcap (e.g. captured with Wireshark/tshark).
Aggregates per-interval stats + top talkers into the DB and feeds the detection engine."""
import time
from collections import Counter as C
from . import db
from .detect import Det
from .scope import ok
def conv(p):
    """scapy packet -> normalized event (or None)"""
    from scapy.all import IP,TCP,UDP,ICMP,ARP,DNSQR
    ts=float(p.time);n=len(p)
    if p.haslayer(ARP) and p[ARP].op in(1,2):return dict(ts=ts,proto='arp',src=p[ARP].psrc,mac=p[ARP].hwsrc,len=n)
    if not p.haslayer(IP):return dict(ts=ts,proto='other',len=n)
    v=dict(ts=ts,src=p[IP].src,dst=p[IP].dst,len=n,proto='other')
    if p.haslayer(TCP):v.update(proto='tcp',dport=p[TCP].dport,flags=str(p[TCP].flags))
    elif p.haslayer(DNSQR):v.update(proto='dns',dns=p[DNSQR].qname.decode(errors='ignore').rstrip('.'))
    elif p.haslayer(UDP):v.update(proto='udp',dport=p[UDP].dport)
    elif p.haslayer(ICMP):v.update(proto='icmp')
    return v
class Agg:
    """rolls events into one traffic row + talker rows every `w` seconds"""
    def __init__(s,w=5):s.w=w;s.r()
    def r(s):s.t0=None;s.n=0;s.b=0;s.pr=C();s.pk=C();s.by=C()
    def add(s,v):
        s.t0=s.t0 or v['ts'];s.n+=1;s.b+=v['len'];pr=v['proto'];s.pr['tcp' if pr=='tcp' else 'udp' if pr in('udp','dns') else pr]+=1
        if pr=='dns':s.pr['dns']+=1
        if v.get('src'):s.pk[v['src']]+=1;s.by[v['src']]+=v['len']
        if v['ts']-s.t0>=s.w:s.flush(v['ts'])
    def flush(s,ts):
        if not s.n:return
        d=max(ts-s.t0,1e-6)
        db.run('insert into traffic values(?,?,?,?,?,?,?,?,?)',(ts,s.n/d,s.b/d,s.pr['tcp'],s.pr['udp'],s.pr['icmp'],s.pr['arp'],s.pr['dns'],s.pr['other']))
        db.many('insert into talkers values(?,?,?,?)',[(ts,i,k,s.by[i]) for i,k in s.pk.most_common(5)]);s.r()
def handle(v,d,a):
    if v and (not v.get('src') or ok(v['src']) or ok(v.get('dst','x'))):a.add(v);d.feed(v)    # lab-only
def live(iface,count=0):
    from scapy.all import sniff
    d,a=Det(),Agg();print(f'[*] monitoring {iface} (Ctrl+C to stop)')
    try:sniff(iface=iface,store=0,count=count,prn=lambda p:handle(conv(p),d,a))
    except KeyboardInterrupt:pass
    a.flush(time.time())
def pcap(f):
    from scapy.all import PcapReader
    d,a=Det(),Agg()
    for p in PcapReader(f):handle(conv(p),d,a)
    a.flush(time.time())
