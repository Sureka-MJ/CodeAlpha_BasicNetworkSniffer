# Basic Network Sniffer

A Python-based network packet sniffer built using **Scapy** for **CodeAlpha Cyber Security Internship — Task 1**. It captures live network traffic and dissects packet headers to display timestamps, protocols, source/destination IP addresses, port numbers, and readable payload previews.

## Features
- Captures live IPv4, IPv6, and ARP network traffic
- Identifies Transport Layer protocols (**TCP**, **UDP**, **ICMP**) along with source/destination ports and TCP flags
- Extracts and decodes printable ASCII characters from raw application-layer payloads

## Prerequisites & Setup
1. **Python 3.x** installed on your system
2. **Scapy:**
   ```bash
   pip install scapy
