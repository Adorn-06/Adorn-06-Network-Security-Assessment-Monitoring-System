"""Stretch goal: ML anomaly detection (Isolation Forest) on per-interval traffic features."""
import pandas as pd
from sklearn.ensemble import IsolationForest
from . import db
from .alerts import fire
def run(c=0.05):
    d=pd.DataFrame(db.q('select * from traffic order by ts'))
    if len(d)<20:return []
    X=d[['pps','bps','tcp','udp','icmp','arp','dns','other']];m=IsolationForest(contamination=c,random_state=1).fit(X)
    d['an']=m.predict(X)==-1;o=d[d.an]
    for _,r in o.iterrows():fire('Medium','ML_ANOMALY','-',f"Traffic interval unusual (pps={r.pps:.0f}, dns={r.dns:.0f}, icmp={r.icmp:.0f}) per Isolation Forest",'',r.ts)
    return o.ts.tolist()
