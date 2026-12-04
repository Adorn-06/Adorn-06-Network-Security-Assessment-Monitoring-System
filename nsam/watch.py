"""Continuous assessment: repeats discover -> scan -> vuln every N seconds, so changes (new devices, opened/closed
ports, new/resolved vulnerabilities) are detected automatically. Run alongside `monitor` for live traffic."""
import time
from . import discovery,scanner,vuln,db
def once(t):
    d=discovery.discover(t);scanner.scan(t);n=vuln.kb()
    return len(d),n
def loop(t,every=300,rounds=0,sleep=time.sleep):
    i=0
    try:
        while True:
            i+=1;h,n=once(t);print(f'[round {i}] {h} hosts up, {n} findings, {len(db.q("select 1 from changes"))} total changes logged')
            if rounds and i>=rounds:break
            sleep(every)
    except KeyboardInterrupt:print('stopped')
