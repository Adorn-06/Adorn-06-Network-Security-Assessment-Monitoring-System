"""Authorization guard: every scan/capture target must pass through need()."""
import ipaddress as i
from .config import SCOPE
class OutOfScope(Exception):pass
def ok(a,s=None):
    try:
        n=[i.ip_network(v,strict=False) for v in (s or SCOPE)]
        t=i.ip_network(str(a),strict=False)           # works for single IP and CIDR
        return any(t.version==k.version and t.subnet_of(k) for k in n)
    except ValueError:return False
def need(a,s=None):
    if not ok(a,s):raise OutOfScope(f'{a} is OUTSIDE authorized scope {s or SCOPE}. Refusing.')
    return a
