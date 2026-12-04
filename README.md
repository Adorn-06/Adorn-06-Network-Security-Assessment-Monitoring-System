# Network Security Assessment & Monitoring System (NSAM)

A Python-based network security assessment and monitoring project developed and tested in an isolated VirtualBox lab. NSAM combines host discovery, port and service scanning, selected configuration checks, live traffic monitoring, alert generation, and a web dashboard. Wireshark was also used separately for manual packet capture and protocol analysis.

## 1. Project Overview

NSAM is intended to help assess and monitor systems in an explicitly authorized lab environment. It uses Nmap for network assessment and Scapy for packet-level monitoring. Results are stored locally and presented through the project dashboard and HTML assessment report.

**Important:** Run the tools only against systems and networks for which you have permission. Review [ROE.md](ROE.md) and define the authorized scope before testing.

## 2. Demonstrated Lab Environment

The assessment documented in this repository used:

| Component | Configuration |
|---|---|
| Scanner and monitoring system | Kali Linux — `192.168.56.101` |
| Assessment target | Windows VM — `192.168.56.102` |
| Host-only network | `192.168.56.0/24` |
| Kali monitoring interface | `eth1` |
| Kali NAT interface | `eth0` |

The results below describe this demonstrated two-VM lab. Other targets or additional virtual machines may be used for future testing, but are not represented as part of the recorded assessment.

## 3. Main Features

- **Host discovery:** identifies reachable hosts within the authorized scope.
- **Port and service scanning:** uses Nmap to identify exposed TCP ports and reported services.
- **Selected security checks:** records selected exposure or configuration findings. The demonstrated assessment included an RDP-related check.
- **Live network monitoring:** uses Scapy to observe traffic on the selected interface.
- **Alert generation:** includes detection for observed port-scan activity and newly detected open ports during scan comparison.
- **Dashboard:** presents project data and monitoring results.
- **Assessment report:** generates an HTML report containing recorded assessment information.
- **Log and anomaly analysis:** includes project modules and controlled tests for log/anomaly-related functionality. This should not be interpreted as a fully deployed enterprise log-management pipeline.
- **Wireshark packet analysis:** Wireshark was used separately for manual network packet capture, filtering, and protocol analysis during lab testing.

## 4. Architecture

```text
                 Authorized Virtual Lab
                          |
              +-----------+-----------+
              |                       |
         Kali Linux                Windows VM
       Scanner/Monitor              Target
        192.168.56.101            192.168.56.102
              |
      +-------+--------+
      |                |
    Nmap             Scapy
      |                |
 Host/port/service   Live packet
 assessment          monitoring
      |                |
      +-------+--------+
              |
       Detection / Storage
              |
       Dashboard / HTML
          Assessment
            Report

 Wireshark: separate manual packet capture
 and protocol analysis on the lab interface.
```

The detection engine processes normalized events for live monitoring and controlled testing. Wireshark is used separately for manual packet capture and protocol analysis; it does not feed packets directly into the NSAM dashboard.

## 5. Technologies Used

- **Operating system:** Kali Linux, Windows
- **Virtualization:** Oracle VirtualBox
- **Programming language:** Python
- **Network assessment:** Nmap
- **Packet monitoring:** Scapy
- * *Wireshark:** Manual packet capture, filtering, and protocol analysis
- **Dashboard and data handling:** Streamlit, Pandas
- **Reporting:** Jinja2 and HTML
- **Testing:** Python `unittest`

See `requirements.txt` for the Python dependencies.

## 6. Setup

### Prerequisites

- Oracle VirtualBox
- Kali Linux VM and a Windows target VM
- Python 3 and `venv`
- Nmap
- Wireshark (for the separate manual packet-analysis activity)

### Configure the lab

1. Create an isolated VirtualBox host-only network using `192.168.56.0/24`.
2. Connect the Kali and Windows VMs to that host-only network.
3. Configure the Kali host-only interface as `eth1` and confirm the lab addresses.
4. Confirm that the Windows target is reachable from Kali.
5. Review `ROE.md` and complete the authorization details before conducting scans.

### Install the project

From the project directory on Kali:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

If Nmap is not installed, install it using your distribution's package manager. Wireshark is a separate application and is not installed by the Python requirements file.

Set the authorized scope to the lab subnet if the project configuration uses `NSAM_SCOPE`:

```bash
export NSAM_SCOPE=192.168.56.0/24
```

Check the command-line options available in the version of the project you have:

```bash
python -m nsam.main --help
```

## 7. Demonstrated Assessment Workflow

The following commands are the commands used in the demonstrated lab. Run them only after confirming the target and scope are authorized.

### Host discovery

```bash
python -m nsam.main discover 192.168.56.102
```

### Port and service scan

```bash
python -m nsam.main scan 192.168.56.102
```

### Selected security check

```bash
python -m nsam.main vuln 192.168.56.102
```

### Live traffic monitoring

```bash
sudo -E env PATH="$PATH" python -m nsam.main monitor eth1
```

Stop monitoring with `Ctrl+C`.

### Controlled port-scan detection test

With monitoring running in the lab, the controlled test used:

```bash
nmap -sS -Pn -p 1-25 192.168.56.102
```

The monitoring module generated a `PORT_SCAN` alert for the observed SYN-probe activity. A scan comparison also recorded a `NEW_PORT_OPEN` alert for the target's TCP port 3389.

### Detection validation and unit tests

The project validation command used was:

```bash
python -m nsam.validate
```

The unit-test command used was:

```bash
python -m unittest discover -s tests -v
```

## 8. Wireshark – Separate Packet Capture and Analysis

Wireshark was used separately for manual network packet capture, filtering, and protocol analysis during lab testing.

Activities performed:

- Captured network traffic on the Kali host-only interface (`eth1`).
- Generated ICMP traffic between Kali Linux and the Windows VM.
- Used the display filter `ip.addr == 192.168.56.102` to isolate traffic involving the Windows target.
- Used the display filter `icmp` to inspect ICMP packets.
- Examined packet-level communication between the lab systems.

Wireshark complements the automated traffic monitoring performed by the NSAM Scapy module. It is not directly integrated into the NSAM dashboard.

Evidence screenshots included in the submission:

- `Wireshark_Live_Capture.png`
- `Wireshark_ICMP_Analysis.png`

## 9. Demonstrated Lab Results

The following are the results recorded during the authorized Kali Linux and Windows virtual-lab tests.

| Activity | Observed result |
|---|---|
| Host discovery | Windows target identified as up |
| Port scanning | TCP port `3389` identified as open |
| Service identification | `ms-wbt-server` reported for port 3389 |
| Selected security check | `MISCONFIG-3389` finding recorded |
| Live traffic monitoring | Lab traffic, including ICMP and ARP, observed |
| Wireshark analysis | ICMP traffic captured and filtered |
| Port-scan detection | `PORT_SCAN` alert generated during controlled scan testing |
| Scan comparison | `NEW_PORT_OPEN` alert recorded for TCP port 3389 |
| Unit testing | 28 tests passed |
| Detection validation | 17 controlled validation scenarios detected |

These are recorded lab results, not claims of production performance. The 17 validation scenarios are controlled test cases and should not be described as a real-world detection rate.

The RDP-related finding is an exposure/configuration observation. The tool-recorded score of `6.5` is not presented as an independently validated official CVSS score. No exploitation or system compromise is claimed.

## 10. Understanding the Dashboard and Report

The dashboard contains both assessment/monitoring information and demonstration data. Any seeded or sample values shown in overview cards (for example, device, port, vulnerability, or alert totals) are demonstration data and must not be interpreted as live totals from the single Windows target.

command: python -m nsam.main dashboard

The final HTML assessment report distinguishes recorded lab evidence from simulated or demonstration entries. The recorded live assessment comprised one target host, one open port, one selected finding, and two live alert records (`NEW_PORT_OPEN` and `PORT_SCAN`).

command: python -m nsam.main report

## 11. Project Structure

The main project components include:

```text
nsam/
    main application and assessment modules
tests/
    automated unit tests
sample/
    sample inputs used for controlled testing (if present)
reports/
    generated assessment report
screenshots/
    project evidence (if present)
README.md
PROJECT_OVERVIEW.md
ROE.md
requirements.txt
generate_final_report.py
```

The exact contents may vary slightly by submission version. Refer to the folders and files included in the submitted archive.

## 12. Scope and Limitations

- The demonstrated assessment was limited to the authorized Windows VM in the isolated host-only lab.
- The recorded port scan identified TCP port 3389; this is not a comprehensive assessment of every possible service or vulnerability.
- The RDP-related result is a selected exposure/configuration finding, not proof of compromise.
- The dashboard may display seeded demonstration data; these values are not all live observations.
- Detection validation was performed using controlled scenarios and does not establish production detection accuracy.
- Wireshark packet analysis was performed separately and is not integrated into the NSAM dashboard.
- The project is a lab prototype and has not been represented as a production-ready enterprise security platform.

## 13. Possible Future Enhancements

- Expand assessment coverage and add additional validation targets.
- Improve alert enrichment, severity handling, and investigation workflows.
- Add more comprehensive log-source ingestion and correlation.
- Add authenticated dashboard access and deployment hardening.
- Integrate packet-capture file analysis as a separately tested feature, if required.

## 14. Authorization and Responsible Use

This project is intended for educational use and authorized security assessment only. Do not scan public IP addresses, third-party systems, or networks without explicit written permission.

Before running the project:

1. Review `ROE.md`.
2. Complete the authorized target, scope, dates, and approval details accurately.
3. Confirm that the target belongs to the lab or that written permission has been obtained.
4. Keep testing within the approved scope.

Do not add fabricated signatures, approvals, or authorization details to the submission.

## 15. Deliverables

The submission package should contain the project source code, dependency list, documentation, rules of engagement, generated assessment report, and relevant evidence screenshots. Include only the final versions required for evaluation; do not include virtual-machine disk images, Python virtual environments, caches, or temporary files.

---

**Project:** Network Security Assessment & Monitoring System (NSAM)  
**Environment:** Kali Linux and Windows virtual machines on an isolated VirtualBox host-only network  
**Purpose:** Educational network security assessment and monitoring in an authorized lab
