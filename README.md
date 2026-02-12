# DDoS Detection System

**Made by Hercules**

A defensive cybersecurity tool for detecting potential Distributed Denial of Service (DDoS) attacks through network traffic analysis and anomaly detection.

**⚠️ IMPORTANT: This is an EDUCATIONAL and DEFENSIVE security tool only. It analyzes traffic to detect attacks - it does NOT generate attacks or malicious traffic.**

## Overview

This system monitors network traffic patterns to identify potential DDoS attacks by analyzing:
- Traffic rate and volume anomalies
- Protocol distribution changes
- Per-IP behavior patterns
- Known attack signatures (SYN floods, UDP floods, ICMP floods)

## Features

- **Multi-Mode Operation:** Live capture, log file analysis, or traffic simulation
- **Statistical Baseline:** Learns normal traffic patterns for anomaly detection
- **Multiple Detection Methods:**
  - Threshold-based detection
  - Statistical deviation analysis
  - Attack pattern recognition
- **Comprehensive Logging:** Console and file output with severity levels
- **Modular Architecture:** Easy to extend and customize

## Attack Types Detected

| Attack Type | Detection Method |
|-------------|------------------|
| SYN Flood | High SYN/ACK ratio analysis |
| UDP Flood | Volume and rate thresholds |
| ICMP Flood | ICMP packet rate monitoring |
| Amplification | Unusual protocol distribution |
| Volumetric | Overall traffic rate analysis |

## Project Structure

```
DDoS Protection/
├── src/
│   ├── __init__.py          # Package initialization
│   ├── packet_capture.py    # Network traffic capture/parsing
│   ├── traffic_analyzer.py  # Traffic pattern analysis
│   ├── ddos_detector.py     # Main detection orchestration
│   └── logger.py            # Logging and alerting
├── data/
│   └── sample_logs.csv      # Sample traffic data for testing
├── docs/
│   └── architecture.md      # System architecture documentation
├── logs/                    # Generated log files (auto-created)
└── README.md               # This file
```

## Requirements

- Python 3.8 or higher
- Linux/Unix environment (recommended for live capture)
- Root/Administrator privileges (for live packet capture only)

### Dependencies

```bash
# Core dependencies
pip install scapy

# Optional (for visualization)
pip install pandas matplotlib
```

## Installation

1. Clone or download the project:
```bash
git clone https://github.com/Jairoy2426/DDoS-Protection.git
cd "DDos Protection"
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

Or install manually:
```bash
pip install scapy
```

## How to Run

### Demo Mode (Quick Start)
Run with sample data to see the system in action:
```bash
python -m src.ddos_detector demo
```

### Simulation Mode (Testing)
Generate simulated traffic with optional attack patterns:
```bash
# With attack simulation
python -m src.ddos_detector simulate -d 60

# Normal traffic only
python -m src.ddos_detector simulate -d 60 --no-attack
```

### Log Analysis Mode
Analyze a log file for attack patterns:
```bash
python -m src.ddos_detector log -f data/sample_logs.csv
```

### Live Capture Mode
Monitor live network traffic (requires root/admin):
```bash
# Linux/macOS
sudo python -m src.ddos_detector live -i eth0 -d 300

# Windows (run as Administrator)
python -m src.ddos_detector live -i "Ethernet" -d 300
```

### Command Line Options

```
usage: ddos_detector.py [-h] [-i INTERFACE] [-f FILE] [-d DURATION]
                        [-w WINDOW] [--no-attack] [-l LOG_DIR] [-v]
                        {live,log,simulate,demo}

positional arguments:
  {live,log,simulate,demo}
                        Detection mode

optional arguments:
  -h, --help            Show help message
  -i, --interface       Network interface for live capture
  -f, --file            Log file path for log mode
  -d, --duration        Duration in seconds (default: 60)
  -w, --window          Analysis window size in seconds (default: 10)
  --no-attack           Disable attack simulation
  -l, --log-dir         Log directory (default: logs)
  -v, --verbose         Enable verbose output
```

## How Detection Works

### 1. Traffic Capture
The system captures network packets (or reads from logs) and extracts key features:
- Source and destination IP addresses
- Protocol type (TCP, UDP, ICMP)
- Packet size and TCP flags
- Timestamp information

### 2. Window-Based Analysis
Traffic is analyzed in rolling time windows (default 10 seconds):
- Packet counts per IP
- Requests per second
- Protocol distribution
- SYN/ACK ratios for TCP

### 3. Baseline Learning
During initial operation, the system learns normal traffic patterns:
- Average packet rates
- Standard deviation of traffic
- Typical protocol mix

### 4. Anomaly Detection
Two complementary methods detect attacks:

**Threshold-Based:**
- Fixed limits for packets/second, per-IP traffic, etc.
- Immediate detection of obvious attacks

**Statistical:**
- Z-score calculation against baseline
- Detects subtle deviations from normal behavior

### 5. Alert Generation
Alerts are generated with severity levels:
- **INFO:** Normal operation
- **WARNING:** Elevated traffic
- **ALERT:** Likely attack
- **CRITICAL:** Confirmed attack pattern

## Sample Output

```
============================================================
DDoS Detection System
Educational and Defensive Security Tool
============================================================

14:32:15 | INFO     | DDoS DETECTION SYSTEM STARTED
14:32:15 | INFO     | Monitoring interface: simulation
14:32:25 | DEBUG    | Window summary: 1000 packets, 100.0 pps, 45 unique IPs
14:32:35 | WARNING  | ⚠️  [WARNING] SYN_FLOOD | Source: 203.0.113.5 | 
                      Potential SYN flood: 85.2% SYN | Metrics: syn_count=127
14:32:35 | CRITICAL | 🚨 [CRITICAL] HIGH_TRAFFIC_RATE | Source: multiple | 
                      Critical traffic rate: 1523 pps
14:32:45 | INFO     | IPs recommended for blocking: 203.0.113.1, 203.0.113.5
```

## Log File Format

Logs are stored in the `logs/` directory with the following format:
```
2024-02-13 14:32:15 | INFO     | DDoS DETECTION SYSTEM STARTED
2024-02-13 14:32:15 | INFO     | Monitoring interface: eth0
2024-02-13 14:32:25 | WARNING  | [WARNING] HIGH_TRAFFIC_RATE | ...
```

## Configuration

Detection thresholds can be customized in `src/ddos_detector.py`:

```python
DetectionThresholds(
    packets_per_second_warning=500,
    packets_per_second_critical=1000,
    packets_per_ip_warning=100,
    packets_per_ip_critical=500,
    syn_ratio_warning=0.7,
    syn_ratio_critical=0.9,
    # ... more thresholds
)
```

## Ethical Disclaimer

**This project is intended for EDUCATIONAL and DEFENSIVE purposes only.**

### Permitted Use:
✅ Learning about network security concepts  
✅ Understanding DDoS attack patterns  
✅ Defending your own networks and systems  
✅ Security research in controlled environments  
✅ Academic study and training  

### Prohibited Use:
❌ Launching attacks against any system  
❌ Testing without explicit authorization  
❌ Any illegal or malicious activity  
❌ Unauthorized network monitoring  

### Legal Notice

Unauthorized access to computer systems, denial of service attacks, and 
network intrusion are serious crimes in most jurisdictions. Violations may 
result in criminal prosecution, fines, and imprisonment.

**Always obtain proper authorization before monitoring any network.**

The authors and contributors of this project:
- Do NOT condone illegal activities
- Are NOT responsible for misuse of this tool
- Provide this software "as-is" for educational purposes

## Contributing

Contributions are welcome! Please ensure any contributions:
1. Focus on defensive and educational purposes
2. Include appropriate documentation
3. Follow the existing code style
4. Include tests where applicable

## License

This project is provided for educational purposes. Please use responsibly and ethically.

## References

- [OWASP DDoS Prevention](https://owasp.org/www-community/attacks/Denial_of_Service)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [CISA DDoS Guidance](https://www.cisa.gov/understanding-denial-service-attacks)

---
**Made by Hercules** | Thank You !!
