"""Module 8: Streamlit dashboard.  Run:  python -m nsam.main dashboard"""
import time,datetime as dt
import pandas as pd,streamlit as st
from nsam import db
from nsam.vuln import risk
from nsam.config import SCOPE,DASH_PW
import hmac
st.set_page_config('NSAM Dashboard',layout='wide',page_icon='🛡️')
Q=lambda s:pd.DataFrame(db.q(s))
def DF(x,**k):
    """st.dataframe that works on old and new Streamlit (use_container_width was deprecated for width='stretch')"""
    try:st.dataframe(x,width='stretch',**k)
    except Exception:st.dataframe(x,use_container_width=True,**k)
def gate():
    """optional login: set NSAM_DASH_PW to require a password (constant-time compare)"""
    if not DASH_PW or st.session_state.get('ok'):return
    st.title('🔒 NSAM login');p=st.text_input('Password',type='password')
    if p and hmac.compare_digest(p.encode(),DASH_PW.encode()):st.session_state['ok']=True;st.rerun()
    elif p:st.error('Wrong password')
    st.stop()
gate()
SC={'Critical':'🟣','High':'🔴','Medium':'🟠','Low':'🟡','Info':'⚪'}
st.title('🛡️ Network Security Assessment & Monitoring');st.caption(f'Authorized scope: {", ".join(SCOPE)}  |  lab use only')
with st.sidebar:
    st.header('Controls');auto=st.checkbox('Auto-refresh (10s)');sv=st.multiselect('Alert severity',list(SC),default=list(SC))
    if st.button('Generate report'):
        from nsam import report;st.success(f'Saved {report.build()}')
    if st.button('Load demo data'):
        from nsam import demo;st.write(demo.run(quiet=True))
d,p,v,a,t,tk,lg,ch,rs=[Q(x) for x in ['select * from devices','select * from ports',"select * from vulns where status='open'",'select * from alerts','select * from traffic','select * from talkers','select * from logs','select * from changes order by ts desc',"select * from vulns where status='resolved'"]]
c=st.columns(6);c[5].metric('Resolved',len(rs));c[0].metric('Devices',len(d));c[1].metric('Open ports',len(p));c[2].metric('Vulnerabilities',len(v))
c[3].metric('Critical/High vulns',int(v.sev.isin(['Critical','High']).sum()) if len(v) else 0);c[4].metric('Alerts',len(a))
T1,T2,T3,T4,T5,T6,T7=st.tabs(['Overview','Devices & Ports','Vulnerabilities','Traffic','Alerts','Logs','Changes'])
with T1:
    l,r=st.columns(2)
    with l:
        st.subheader('Vulnerabilities by severity')
        if len(v):st.bar_chart(v.sev.value_counts().reindex(list(SC)).dropna())
    with r:
        st.subheader('Alerts by rule')
        if len(a):st.bar_chart(a.rule.value_counts())
    st.subheader('Host risk ranking')
    if len(d):DF(pd.DataFrame([dict(ip=x,risk=risk(x)) for x in d.ip]).sort_values('risk',ascending=False),hide_index=True)
with T2:
    if len(d):
        d['first']=pd.to_datetime(d['first'],unit='s');d['last']=pd.to_datetime(d['last'],unit='s');d['status']=d.known.map({1:'known',0:'NEW / unknown'})
        st.subheader('Devices');DF(d[['ip','mac','vendor','host','os','status','first','last']],hide_index=True)
        st.subheader('Open ports & services');h=st.selectbox('Host',['All']+list(d.ip));DF(p if h=='All' else p[p.ip==h],hide_index=True)
with T3:
    if len(v):
        s=st.multiselect('Filter severity',list(SC),default=list(SC),key='vs');w=v[v.sev.isin(s)].copy();w['sev']=w.sev.map(lambda x:f'{SC[x]} {x}')
        DF(w[['sev','ip','port','cve','cvss','descr','fix','src']],hide_index=True)
with T4:
    if len(t):
        t['time']=pd.to_datetime(t.ts,unit='s');t=t.set_index('time')
        st.subheader('Packets per second');st.line_chart(t.pps);st.subheader('Protocol mix');st.area_chart(t[['tcp','udp','icmp','arp','dns','other']])
        if len(tk):st.subheader('Top talkers (bytes)');st.bar_chart(tk.groupby('ip').bytes.sum().sort_values(ascending=False).head(8))
    else:st.info('No traffic captured yet. Run: python -m nsam.main monitor <iface>')
with T5:
    if len(a):
        a['time']=pd.to_datetime(a.ts,unit='s');a=a[a.sev.isin(sv)].sort_values('ts',ascending=False);a['sev']=a.sev.map(lambda x:f'{SC.get(x,"")} {x}')
        DF(a[['time','sev','rule','ip','descr','mitre']],hide_index=True)
    else:st.success('No alerts.')
with T6:
    if len(lg):lg['time']=pd.to_datetime(lg.ts,unit='s');DF(lg[['time','src','kind','ip','user','msg']].sort_values('time',ascending=False).head(500),hide_index=True)
with T7:
    st.subheader('Change log (what changed between scans)')
    if len(ch):ch['time']=pd.to_datetime(ch.ts,unit='s');DF(ch[['time','ip','kind','detail']],hide_index=True)
    else:st.info('No changes recorded yet.')
    if len(rs):st.subheader('Resolved findings');rs['resolved']=pd.to_datetime(rs.resolved,unit='s');DF(rs[['resolved','ip','port','cve','descr']],hide_index=True)
if auto:time.sleep(10);st.rerun()
