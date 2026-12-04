# Network Security Assessment \& Monitoring System (NSAM)

## Project Description

NSAM is a Python-based network security assessment and monitoring tool developed for an authorized virtual lab environment.

## Key Features

* Network host discovery
* Port and service scanning
* Vulnerability and misconfiguration identification
* Live network traffic monitoring
* Suspicious activity detection and alert generation
* Log analysis and anomaly detection
* SQLite-based result storage
* Streamlit dashboard
* HTML assessment report generation
* Wireshark was used separately for manual network packet capture, filtering, and protocol analysis during lab testing

## Technologies Used

* Python
* Nmap
* Scapy
* SQLite
* Streamlit
* Pandas
* Scikit-learn
* Jinja2
* Wireshark

## Lab Environment

* Scanner: Kali Linux (192.168.56.101)
* Target: Windows VM (192.168.56.102)
* Network: VirtualBox host-only network (192.168.56.0/24)

## Testing

The project includes unit tests and controlled detection-validation scenarios. Simulated validation results are distinguished from live lab evidence in the final report.

## Authorization

Testing was restricted to the authorized virtual lab scope documented in ROE.md.

