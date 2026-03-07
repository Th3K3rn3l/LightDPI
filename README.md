# 📡 LightDPI: High-Performance L7 Network Sniffer

![C++](https://img.shields.io/badge/C++-17-blue.svg?style=for-the-badge&logo=c%2B%2B)
![License](https://img.shields.io/badge/License-MIT-green.svg?style=for-the-badge)
![Linux](https://img.shields.io/badge/Platform-Linux-orange.svg?style=for-the-badge&logo=linux)
![libpcap](https://img.shields.io/badge/Dependency-libpcap-red.svg?style=for-the-badge)

**LightDPI** is a lightweight, high-performance Deep Packet Inspection (DPI) engine written in C++17. Designed for students and engineers interested in SORM, traffic monitoring, and protocol analysis. It performs wire-speed packet capture and deep L7 protocol identification using signature heuristics.

---

## 🚀 Key Features

*   **⚡ Real-time Packet Capture**: Leverages `libpcap` for efficient raw socket processing.
*   **🧩 Bidirectional Flow Tracking**: Intelligent 5-tuple normalization to track sessions (flows) regardless of direction.
*   **🔍 L7 Protocol Identification**:
    *   **TLS/SSL**: Deep SNI (Server Name Indication) extraction from ClientHello.
    *   **DNS**: Recursive parsing of DNS queries and responses.
    *   **Web**: Recognition of HTTP (GET, POST, etc.) and web-service signatures.
    *   **Encrypted Traffic**: Heuristics for **WireGuard**, **SSH**, **IKEv2/IPsec**, and **BitTorrent uTP**.
    *   **Mail**: Support for SMTP, POP3, and IMAP.
*   **🛡️ Robust Parsing**: Built-in bounds checking to prevent buffer overflows during binary protocol analysis.
*   **📊 Flow Statistics**: Real-time bidirectional reporting on traffic volume, packet counts, and detected applications.

---

## 🛠️ Tech Stack & Architecture

*   **Language**: C++17 (Modern OOP, RAII, Smart Pointers).
*   **Network Stack**: Ethernet, VLAN (802.1Q), IPv4, TCP/UDP/ICMP.
*   **Data Structures**: Optimized `std::unordered_map` with a custom 5-tuple hasher for $O(1)$ flow lookups.
*   **Safety**: Static analysis-friendly code with strict pointer validation.

---

## 📦 Installation

### Prerequisites
Make sure you have `libpcap` and `cmake` installed:
```bash
sudo apt update && sudo apt install -y libpcap-dev cmake build-essential
```

### Build
```bash
mkdir build && cd build
cmake ..
make -j$(nproc)
```

---

## 🎮 Usage

Run with root privileges to enable promiscuous mode:

```bash
# General monitoring
sudo ./sniffer eth0

# Filtering specific L7 protocols
sudo ./sniffer eth0 -dns -tls -ssh
```

### Sample Output
```text
>>> Launching traffic monitoring on interface eth0...
[IP/TCP/SNI: github.com] 192.168.1.5:54322 -> 140.82.121.4:443 (517 bytes)
[IP/UDP/DNS: google.com] 192.168.1.5:48211 -> 8.8.8.8:53 (72 bytes)
[IP/TCP/SSH  ] 10.0.0.2:22 -> 10.0.0.45:39210 (1240 bytes)
```

---

## 🧪 Deep Dive: DPI Logic

The engine uses a **multi-stage inspection** process:
1.  **L2/L3 Dissection**: Validates Ethernet frames and handles VLAN tags.
2.  **Flow Correlation**: Matches packets to existing sessions using a normalized 5-tuple (SrcIP, DstIP, SrcPort, DstPort, Proto).
3.  **L7 Heuristics**: 
    -   Examines the first 10 packets of a flow (configurable) to identify the application.
    -   Uses offset-based signature matching for performance.
    -   Implements a custom DNS label decoder to extract domains without heavy libraries.
