# Packet Analyzer

A lightweight network watchdog built with Python and Scapy. It captures live traffic, shows it in a terminal dashboard, and raises plain-English alerts for unusual hosts, forbidden connections and a sensor that has gone blind.

!\[Demo](Demo.gif)

Built as a portfolio project to demonstrate practical networking, Python, and cybersecurity fundamentals.

\---

## Features

* **Live packet capture** using Scapy, with protocol/IP/port/size extraction
* **CLI filtering** — filter by protocol (TCP/UDP/ICMP), packet count, and network interface
* **Live-updating terminal dashboard** built with `rich` — color-coded protocol table
* **CSV export** of captured session data for later analysis
* **Session summary statistics** — protocol breakdown, top talkers, total data captured
* **Graceful interrupt handling** — Ctrl+C mid-capture still saves data and shows a summary
* **Anomaly detection** using scikit-learn (Isolation Forest) to flag source IPs showing potential port-scan or traffic-burst behavior
* **Traffic direction awareness** — classifies each packet as outbound, inbound, or internal, so alerts distinguish a local device uploading from an external server streaming to you
* **Plain-English alerts** — every finding has a severity, what happened, what normal looks like, and what to check next; the capturing machine is labeled and excluded so the tool doesn't accuse itself
* **Sensor health monitoring** — alerts when capture goes silent or stops with an error, so a blind sensor isn't mistaken for a quiet network
* **Zone rules** - define network zones and forbidden paths in zones.json
* **Exfiltration watch** - flags large or slow, steady uploads using only size, direction and timing


\---

## Tech Stack

|Tool|Purpose|
|-|-|
|Python 3.10+|Core language|
|[Scapy](https://scapy.net/)|Packet capture and parsing|
|[Rich](https://github.com/Textualize/rich)|Live terminal table/dashboard|
|[pandas](https://pandas.pydata.org/)|CSV export and stats|
|scikit-learn|Anomaly detection *(planned)*|
|[Npcap](https://npcap.com/)|Windows packet capture driver|

Built with the help of [Antigravity](https://antigravity.google) (Google's agentic IDE) as an AI-assisted development environment.

\---

## Requirements

* Windows 10/11, macOS, or Linux
* Python 3.9+
* Npcap (Windows) or libpcap (macOS/Linux) for raw packet access
* Administrator/root privileges to run (packet capture requires elevated access)

\---

## Installation

```bash
# Clone the repo
git clone https://github.com/<your-username>/packet-analyzer.git
cd packet-analyzer

# Create and activate a virtual environment
python3 -m venv venv
source venv/Scripts/activate    # Git Bash on Windows
# venv\\\\\\\\\\\\\\\\Scripts\\\\\\\\\\\\\\\\activate          # Windows CMD
# source venv/bin/activate       # macOS/Linux

# Install dependencies
pip install -r requirements.txt
```

**Windows users:** install [Npcap](https://npcap.com/) first (check "WinPcap API-compatible mode" during setup) — required for Scapy to capture packets.

\---

## Usage

Run as Administrator/root (required for raw packet capture):

```bash
python sniffer.py --help
```

**Basic capture (20 packets, default):**

```bash
python sniffer.py
```

**Filter by protocol:**

```bash
python sniffer.py --protocol tcp --count 50
python sniffer.py --protocol udp
```

**Specify a network interface:**

```bash
python sniffer.py --interface "Wi-Fi" --count 100
```

**Export captured data to CSV:**

```bash
python sniffer.py --count 50 --export capture.csv
```

**Enable anomaly detection (flags source IPs with unusual behavior, e.g. potential port scans):**

```bash
python sniffer.py --count 100 --detect-anomalies
```

**For stall alerts:**

```bash
python sniffer.py --count 1000 --stall-seconds 10  
```

Requires at least 5 source IPs that each sent 5 or more packets; smaller or sparser captures skip detection with a message explaining why. Packet rate uses a minimum 1-second window so short bursts aren't mistaken for flooding.

Press **Ctrl+C** at any time to stop capture early — a summary will still print and the CSV (if requested) will still save whatever was captured.

### Example output

```
Packet Analyzer — Protocol: tcp | Count: 10 | Interface: auto

┏━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━┳════════┓
┃ No. ┃ Source IP     ┃ Destination IP┃ Protocol ┃ Src Port  ┃ Dst Port    ┃  Size  ┃
┡━━━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━╇════════┩
│  1  │ 192.168.1.5   │ 142.250.190.14│  TCP     │  54213    │  443        │  74    │
└─────┴───────────────┴───────────────┴──────────┴───────────┴─────────────┴────────┘

**Example alert:**
```
HIGH — 10.0.0.5
    What: contacted 30 different ports, which looks like a port scan; sent unusually large packets (average 1400 bytes), a possible large upload or data exfiltration
    Normal: other hosts averaged 10 packets, 3 ports, 500 bytes per packet and 5.0 packets/sec
    Check: check why this host is probing many ports; check what this device is uploading and where it is going

```
**Zone rules:**

1. Edit `zones.json` to match your network. It is checked automatically after each capture.
2. `zones` maps a name to a list of networks. The most specific match wins.
3. `internet` (non-local addresses) and `unzoned` (local, but in no zone) are built in.
4. Each rule has `from`, `to`, and optionally `ports` (destination ports), `severity` and `reason`.
5. A rule without `ports` also matches reply packets going in that direction.

```
***Exfiltration watch:**
Runs after each capture. It alerts when a local device sends at least 3x more than it receives from one external destination, and either sends 1 MB or more, or sends 200 KB or more across six or more 10-second windows. Thresholds and approved destinations are set at the top of exfil.py.

Running the test :

```bash
python -m unittest -v
```
The tests use made-up packets, so they need no network or Administrator rights. They cover direction classification, alerts, the small-sample anomaly guard, sensor health, zone rules and exfiltration. They do not cover live capture or packet parsing.

Summary
Total packets captured: 10
Protocol breakdown: TCP 80% | UDP 20%
Top talkers: 192.168.1.5 (8 packets), 192.168.1.20 (2 packets)
Total data captured: 6.2 KB
```

\---

## Project Structure

```
packet-analyzer/
├── sniffer.py          # Capture, direction classification, anomaly detection
├── alerts.py           # Alert class: severity + plain-English explanations
├── health.py           # Sensor health monitor
├── zones.py            # Zone rule checking
├── zones.json          # Your zone and rules
├── exfil.py            # Exfiltration watch
├── test_analyzer.py    # Unit tests
├── requirements.txt    # Python dependencies
├── demo.gif            # Demo shown at the top of this README
├── LICENSE
├── .gitignore
└── README.md

```

## How It Works

```
Network Interface (Npcap/libpcap)
        |
        v
   Scapy sniff()  --->  BPF filter (protocol)          Sensor health monitor
        |                                              (watches for silence/errors)
        |
        v
  Packet Parser (IP / ports / protocol / size / direction)
        |
        +--->  Rich Live Table (real-time display)
        +--->  pandas DataFrame  --->  CSV export
        +--->  Zone rules ------------------------------------+
        +---> Exfiltration watch -----------------------------+
        +--->  Per-source-IP features (this machine excluded) |
                      |                                       |
                      v                                       |
            Isolation Forest (anomaly detection)              |
                      |                                       |
                      v                                       |
            Alert (severity, what, normal, check)<------------+

```
\---


**Build stages:**

1. Environment setup (Python, Scapy, Npcap, virtual environment, Git/GitHub)
2. Core packet capture loop — IP/protocol/port/size extraction with graceful error handling
3. CLI argument parsing (`argparse`) — protocol/count/interface filtering using Scapy's BPF filter
4. Live terminal dashboard using `rich` (`Live` + `Table`) with color-coded protocols
5. CSV export (`pandas`) and session summary statistics, with graceful Ctrl+C handling
6. Anomaly detection using scikit-learn (Isolation Forest) — per-source-IP feature engineering (unique ports contacted, packet rate, average size) to flag possible port scans or traffic bursts
7. Polish: LICENSE, demo GIF, and architecture diagram
8. Anomaly-detection fixes: minimum 5 packets per host, minimum 5 qualifying hosts, 1-second minimum window for packet rate
9. Traffic direction awareness (outbound / inbound / internal) using the `ipaddress` module
10. Structured alerts with severity and plain-English explanations; capturing machine labeled and excluded from comparison

\---

## Known Limitations

- With only a few qualifying hosts, Isolation Forest will always flag the most extreme one, so a single flag in a small capture is not proof of an attack. Detection is skipped when fewer than 5 hosts have enough traffic.
- Local IPv6 detection assumes a /64 home prefix, and "this machine" labeling relies on matching the capture interface's MAC address. Both are best-effort.
- Scapy is not built for high-throughput links, so this tool targets small networks, labs, and branch offices.
- Exfiltration thresholds are fixed, judged per destination within one capture. Uploads split across many addresses can be missed, and backups or video calls can trigger alerts.

\---

## Legal \& Ethical Note

This tool is intended for capturing traffic **only on networks you own or have explicit permission to monitor** (e.g., your own home network). Capturing traffic on networks you don't control or don't have permission to monitor (public Wi-Fi, college/office networks, etc.) may be illegal. Use responsibly.

\---

