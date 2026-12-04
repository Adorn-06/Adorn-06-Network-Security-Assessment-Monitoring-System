import os
# ---- AUTHORIZED SCOPE: edit to match your lab's Rules of Engagement ----
SCOPE=os.getenv('NSAM_SCOPE','192.168.56.0/24').split(',')
GATEWAY=os.getenv('NSAM_GATEWAY','192.168.56.1')
DNS_ALLOW=('amazonaws.com','cloudfront.net','akamaiedge.net','googleusercontent.com','in-addr.arpa','ip6.arpa','local','lab')
DASH_PW=os.getenv('NSAM_DASH_PW','')   # set to require a dashboard password
DB=os.getenv('NSAM_DB','nsam.sqlite')
# ---- detection thresholds ----
T=dict(slow_ports=40,slow_win=300,ddos_srcs=10,arp_ttl=600,ok_win=300,dns_label=40,dns_ent=3.8,scan_ports=20,scan_win=10,syn_cnt=100,syn_win=5,syn_ratio=0.2,brute_cnt=5,brute_win=60,dns_len=50,dns_cnt=100,dns_win=10)
# ---- alert channels (optional) ----
TG_TOKEN=os.getenv('NSAM_TG_TOKEN','');TG_CHAT=os.getenv('NSAM_TG_CHAT','')
SMTP=dict(host=os.getenv('NSAM_SMTP_HOST',''),port=587,user=os.getenv('NSAM_SMTP_USER',''),pw=os.getenv('NSAM_SMTP_PW',''),to=os.getenv('NSAM_MAIL_TO',''))
NVD_KEY=os.getenv('NSAM_NVD_KEY','')
