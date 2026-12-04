# Rules of Engagement (Authorization Document)

| Item | Value |
|---|---|
| Project | Network Security Assessment & Monitoring System |
| Team members | _(names + roll numbers)_ |
| Faculty / authorizer | _(name, signature, date)_ |
| Authorized IP range | `192.168.56.0/24` (VirtualBox host-only lab network) |
| Authorized systems | Kali Linux scanner (`192.168.56.101`, interface `eth1`); Windows VM target (`192.168.56.102`) |
| Network configuration | Kali uses NAT (`eth0`) for internet access and the host-only adapter (`eth1`) for lab traffic. The Windows target uses the host-only network. |
| Permitted activities | Host discovery, port/service scanning, vulnerability identification, passive traffic capture, log analysis, and controlled detection simulations against the authorized lab target |
| Prohibited | Scanning or testing targets outside the authorized range, DoS against shared infrastructure, unauthorized exploitation, data exfiltration, and scanning college, home, or public networks |
| Test window | _(dates and times)_ |
| Tool enforcement | `nsam/scope.py` enforces the configured `NSAM_SCOPE` for supported scan operations. Packet monitoring applies the configured scope filter. |
| Emergency stop | Stop the monitoring process with `Ctrl+C` and power off or disconnect the lab VMs if necessary. |

Prepared by: 
            Adorn Cyriac Mathew
            Hariharan
            Kaviya M
            Rahul Kumar
            
Date: 
     30/11/2026
