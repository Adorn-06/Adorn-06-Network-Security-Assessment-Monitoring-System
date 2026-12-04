import sqlite3,time
from .config import DB
S='''
create table if not exists devices(ip text primary key,mac text,vendor text,host text,os text,first real,last real,known int default 0);
create table if not exists ports(ip text,port int,proto text,svc text,prod text,ver text,state text,ts real,primary key(ip,port,proto));
create table if not exists vulns(id integer primary key autoincrement,ip text,port int,svc text,cve text,cvss real,sev text,descr text,fix text,src text,ts real,status text default 'open',resolved real,unique(ip,port,cve));
create table if not exists traffic(ts real,pps real,bps real,tcp int,udp int,icmp int,arp int,dns int,other int);
create table if not exists talkers(ts real,ip text,pkts int,bytes int);
create table if not exists logs(id integer primary key autoincrement,ts real,src text,host text,kind text,ip text,user text,msg text,unique(ts,src,kind,ip,user,msg));
create table if not exists changes(id integer primary key autoincrement,ts real,ip text,kind text,detail text);
create table if not exists scans(id integer primary key autoincrement,ts real,kind text,target text,hosts int);
create table if not exists alerts(id integer primary key autoincrement,ts real,sev text,rule text,ip text,descr text,mitre text,ch text);
'''
def c():
    x=sqlite3.connect(DB);x.row_factory=sqlite3.Row;return x
def init():
    x=c();x.executescript(S);x.commit();return x
def q(s,a=()):
    x=init();r=[dict(k) for k in x.execute(s,a)];x.close();return r
def run(s,a=()):
    x=init();x.execute(s,a);x.commit();x.close()
def many(s,a):
    x=init();x.executemany(s,a);x.commit();x.close()
def reset():
    x=c()
    for t in ['devices','ports','vulns','traffic','talkers','logs','alerts','changes','scans']:x.execute(f'drop table if exists {t}')
    x.commit();x.close();init()
now=time.time

def chg(ip,kind,detail):run('insert into changes(ts,ip,kind,detail) values(?,?,?,?)',(now(),ip,kind,detail))
