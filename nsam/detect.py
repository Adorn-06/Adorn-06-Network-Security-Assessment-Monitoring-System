"""Module 5: rule-based suspicious-activity engine. Input = normalized packet events, so it works
live (Scapy), from a .pcap, or from tests.  ev = dict(ts,src,dst,proto,dport,flags,len,mac,dns)
v2 fixes: stealth (FIN/NULL/Xmas) + slow scans, horizontal sweeps, distributed SYN floods,
ARP-change false-positive handling, entropy-based DNS tunnelling (with allow-list)."""
import math
from collections import defaultdict as D,deque
from .config import T,GATEWAY,DNS_ALLOW
from .alerts import fire
PROBE={'S','F','','0','N','FPU'}          # SYN, FIN, NULL, Xmas flag combos used by scanners
def ent(s):
    """Shannon entropy (bits/char): random/base64 labels score high, readable names low"""
    return -sum(c/len(s)*math.log2(c/len(s)) for c in map(s.count,set(s))) if s else 0
class Win:
    """sliding time window with O(1) distinct-key count"""
    def __init__(s,w):s.w=w;s.q=deque();s.c={}
    def trim(s,ts):
        while s.q and s.q[0][0]<ts-s.w:
            k=s.q.popleft()[1];s.c[k]-=1
            if not s.c[k]:del s.c[k]
    def add(s,ts,k):s.trim(ts);s.q.append((ts,k));s.c[k]=s.c.get(k,0)+1
    def n(s):return len(s.c)          # distinct keys
    def __len__(s):return len(s.q)    # total events
class Det:
    def __init__(s,emit=fire,t=None):
        s.e=emit;s.t=t or T;s.i=0;t=s.t
        s.fp=D(lambda:Win(t['scan_win']));s.sp=D(lambda:Win(t['slow_win']));s.fd=D(lambda:Win(t['scan_win']));s.sw=D(lambda:Win(t['scan_win']))
        s.syn=D(lambda:Win(t['syn_win']));s.ack=D(lambda:Win(t['syn_win']));s.ds=D(lambda:Win(t['syn_win']));s.da=D(lambda:Win(t['syn_win']))
        s.arp={};s.fired={};s.dq=D(lambda:Win(t['dns_win']))
    def feed(s,v):
        ts,src,pr=v['ts'],v.get('src'),v['proto'];t=s.t;s.i+=1
        if pr=='arp':return s.arp_chk(v)
        if pr=='dns':s.dns(v)
        if not src:return
        dst=v.get('dst')
        if pr=='icmp':s.sweep(src,dst,ts)
        if pr!='tcp':return
        f=v.get('flags','')
        if f in PROBE:
            s.fp[src].add(ts,v.get('dport'));s.sp[src].add(ts,v.get('dport'));s.sweep(src,dst,ts)
            n=s.fp[src].n();m=s.sp[src].n()
            if n>=t['scan_ports']:
                k={'S':'SYN','F':'FIN','':'NULL','0':'NULL','N':'NULL','FPU':'Xmas'}[f]
                s.fired[src]=ts;s.e('High','PORT_SCAN',src,f"{src} probed {n} distinct ports in {t['scan_win']}s ({k} probes)",'T1046',ts)
            elif m>=t['slow_ports'] and ts-s.fired.get(src,-1e12)>t['slow_win']:   # not just the tail of an already-reported fast scan
               s.e('Medium','SLOW_PORT_SCAN',src,f"{src} probed {m} distinct ports over {t['slow_win']}s (low-and-slow scan)",'T1046',ts)
        if f=='S':
            s.i+=1;s.syn[src].add(ts,s.i);s.ack[src].trim(ts);s.ds[dst].add(ts,src);s.da[dst].trim(ts)
            a,b=len(s.syn[src]),len(s.ack[src])
            if a>=t['syn_cnt'] and b<a*t['syn_ratio'] and s.fp[src].n()<t['scan_ports']:
                s.e('Critical','SYN_FLOOD',src,f"{a} SYNs vs {b} ACKs in {t['syn_win']}s from {src}",'T1498',ts)
            w=s.ds[dst]
            if len(w)>=t['syn_cnt'] and w.n()>=t['ddos_srcs'] and len(s.da[dst])<len(w)*t['syn_ratio']:
                s.e('Critical','SYN_FLOOD_DISTRIBUTED',dst,f"{len(w)} SYNs from {w.n()} different sources to {dst} in {t['syn_win']}s, few handshakes completed",'T1498',ts)
        elif 'A' in f:s.i+=1;s.ack[src].add(ts,s.i);s.da[dst].add(ts,s.i)
    def sweep(s,src,dst,ts):
        w=s.sw[src];w.add(ts,dst)
        if w.n()>=15:s.e('Medium','HOST_SWEEP',src,f"{src} probed {w.n()} different hosts in {s.t['scan_win']}s",'T1018',ts)
    def arp_chk(s,v):
        ip,mac,ts=v.get('src'),v.get('mac'),v['ts']
        if not ip or not mac or ip=='0.0.0.0':return
        o=s.arp.get(ip);s.arp[ip]=(mac,ts)
        if o and o[0]!=mac:
            if ts-o[1]>s.t['arp_ttl']:          # old entry silent for a long time: likely replaced NIC / DHCP reuse
                s.e('Low','ARP_MAC_CHANGE',ip,f'{ip} now uses {mac} (was {o[0]}, silent {int(ts-o[1])}s) - probably legitimate, verify','T1557.002',ts)
            else:s.e('Critical' if ip==GATEWAY else 'High','ARP_SPOOF',ip,f'{ip}{" (gateway)" if ip==GATEWAY else ""} changed MAC {o[0]} -> {mac} within {int(ts-o[1])}s (possible ARP poisoning)','T1557.002',ts)
    def dns(s,v):
        q=(v.get('dns') or '').lower().rstrip('.');src=v.get('src');ts=v['ts'];t=s.t
        if not q or q.endswith(DNS_ALLOW):return
        L=max(q.split('.'),key=len)
        if len(L)>=60 or (len(L)>=t['dns_label'] and ent(L)>=t['dns_ent']):
            s.e('Medium','DNS_LONG_QUERY',src,f'Suspicious DNS label ({len(L)} chars, entropy {ent(L):.1f}): {q[:60]}... (tunnelling?)','T1071.004',ts)
        w=s.dq[src];w.add(ts,s.i);s.i+=1
        if len(w)>=t['dns_cnt']:s.e('Medium','DNS_HIGH_RATE',src,f"{len(w)} DNS queries in {t['dns_win']}s",'T1071.004',ts)
