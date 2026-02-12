# DDoS Detection System - Architecture Documentation

**Made by Hercules**

## Overview

This document describes the architecture of the DDoS Detection System, a defensive
security tool designed to identify potential Distributed Denial of Service attacks
through network traffic analysis and anomaly detection.

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        DDoS Detection System                                 │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌──────────────────┐    ┌───────────────────┐    ┌──────────────────────┐  │
│  │  Packet Capture  │───▶│ Traffic Analyzer  │───▶│   DDoS Detector      │  │
│  │                  │    │                   │    │                      │  │
│  │  - Live capture  │    │  - Window stats   │    │  - Threshold checks  │  │
│  │  - Log parsing   │    │  - Baseline calc  │    │  - Alert generation  │  │
│  │  - Simulation    │    │  - Anomaly scores │    │  - Event management  │  │
│  └──────────────────┘    └───────────────────┘    └──────────────────────┘  │
│           │                       │                         │                │
│           │                       │                         ▼                │
│           │                       │              ┌──────────────────────┐   │
│           │                       │              │       Logger         │   │
│           │                       │              │                      │   │
│           └───────────────────────┴─────────────▶│  - Console output    │   │
│                                                  │  - File logging      │   │
│                                                  │  - Alert formatting  │   │
│                                                  └──────────────────────┘   │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Component Details

### 1. Packet Capture Module (`packet_capture.py`)

**Purpose:** Acquire network traffic data for analysis.

**Data Sources:**
- **Live Capture:** Uses scapy for real-time packet sniffing (requires root/admin)
- **Log Parsing:** Reads historical traffic from CSV files
- **Simulation:** Generates synthetic traffic patterns for testing

**Output:** `PacketInfo` named tuples containing:
- Timestamp
- Source/Destination IP
- Protocol (TCP/UDP/ICMP)
- Source/Destination Port
- Packet Size
- TCP Flags

```python
PacketInfo = namedtuple('PacketInfo', [
    'timestamp', 'source_ip', 'dest_ip', 'protocol',
    'source_port', 'dest_port', 'packet_size', 'flags'
])
```

### 2. Traffic Analyzer Module (`traffic_analyzer.py`)

**Purpose:** Analyze traffic patterns and establish baseline behavior.

**Key Features:**

#### Rolling Time Windows
- Configurable window size (default: 10 seconds)
- Maintains history for baseline calculation
- Automatic window rotation based on timestamps

#### Per-IP Statistics
```python
TrafficStats:
    - packet_count: Total packets from IP
    - byte_count: Total bytes from IP
    - tcp/udp/icmp_count: Protocol breakdown
    - syn_count: TCP SYN packets (flood indicator)
    - unique_ports: Port diversity tracking
```

#### Baseline Statistics
```python
BaselineStats:
    - avg_packets_per_window: Normal packet volume
    - avg_requests_per_second: Normal traffic rate
    - std_dev_packets: Variation in packet counts
    - std_dev_rate: Variation in rates
    - protocol_distribution: Normal protocol mix
```

#### Anomaly Scoring
Calculates deviation from baseline using multiple factors:
1. **Rate Anomaly:** Z-score of current rate vs baseline
2. **Volume Anomaly:** Z-score of packet count vs baseline
3. **Concentration Anomaly:** Traffic from top IPs as % of total
4. **Protocol Anomaly:** Deviation from normal protocol distribution
5. **SYN Flood Indicator:** Ratio of SYN to total TCP packets

### 3. DDoS Detector Module (`ddos_detector.py`)

**Purpose:** Orchestrate detection and generate actionable alerts.

**Detection Methods:**

#### Threshold-Based Detection
| Metric | Warning | Critical |
|--------|---------|----------|
| Packets/Second | 500 | 1000 |
| Packets/IP | 100 | 500 |
| SYN Ratio | 70% | 90% |
| ICMP Rate | 100 pps | 500 pps |
| UDP Rate | 200 pps | 1000 pps |

#### Statistical Detection
- Uses baseline + standard deviation approach
- Warning: 2 standard deviations above mean
- Critical: 3 standard deviations above mean

#### Attack Types Detected
1. **SYN Flood:** High ratio of SYN packets without ACK
2. **UDP Flood:** Excessive UDP traffic volume
3. **ICMP Flood:** Excessive ping/ICMP traffic
4. **Volume-Based:** Overall traffic exceeding thresholds
5. **Concentration Attack:** Few IPs generating most traffic

**Alert Severity Levels:**
- `INFO`: Normal operation, status updates
- `WARNING`: Elevated traffic, potential threat
- `ALERT`: Likely attack, investigation recommended
- `CRITICAL`: Confirmed attack pattern, immediate action needed

### 4. Logger Module (`logger.py`)

**Purpose:** Provide consistent, structured logging for all components.

**Features:**
- Dual output (console + file)
- Timestamp formatting
- Severity-based formatting
- Structured alert logging with metrics
- Session summaries

## Data Flow

```
1. CAPTURE PHASE
   ┌─────────────┐
   │   Network   │──────▶ PacketInfo objects
   │   Traffic   │
   └─────────────┘

2. ANALYSIS PHASE
   ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
   │  PacketInfo │────▶│   Update    │────▶│   Window    │
   │   Stream    │     │   Stats     │     │   Summary   │
   └─────────────┘     └─────────────┘     └─────────────┘

3. DETECTION PHASE
   ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
   │   Window    │────▶│  Threshold  │────▶│   Alerts    │
   │   Summary   │     │   Checks    │     │             │
   └─────────────┘     └─────────────┘     └─────────────┘
                              │
                              ▼
                       ┌─────────────┐
                       │  Statistical│
                       │   Analysis  │
                       └─────────────┘

4. LOGGING PHASE
   ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
   │   Alerts    │────▶│   Logger    │────▶│  Console +  │
   │             │     │             │     │   Files     │
   └─────────────┘     └─────────────┘     └─────────────┘
```

## Detection Algorithm

### Phase 1: Baseline Learning
```
FOR each time window:
    1. Collect packet statistics
    2. Update historical averages
    3. Calculate standard deviations
    4. Build protocol distribution profile
    
UNTIL baseline_samples >= 10 windows
```

### Phase 2: Anomaly Detection
```
FOR each completed window:
    1. Calculate Z-scores for rate and volume
    2. Check traffic concentration
    3. Analyze protocol distribution
    4. Check SYN/ACK ratios
    5. Calculate composite anomaly score
    
    IF anomaly_score > threshold:
        GENERATE alert
        TRACK suspicious IPs
```

### Phase 3: Alert Correlation
```
FOR each alert:
    1. Check for existing attack event
    2. Update or create event record
    3. Track IP reputation (strike system)
    4. Log alert with context
    
    IF ip_strikes >= 5:
        RECOMMEND blocking
```

## Configuration

### Detection Thresholds
```python
DetectionThresholds:
    packets_per_second_warning: 500
    packets_per_second_critical: 1000
    packets_per_ip_warning: 100
    packets_per_ip_critical: 500
    syn_ratio_warning: 0.7
    syn_ratio_critical: 0.9
    anomaly_score_warning: 0.4
    anomaly_score_critical: 0.7
```

### Analysis Parameters
```python
window_size_seconds: 10      # Analysis window duration
max_windows: 60              # History retention
baseline_learning_windows: 30 # Samples for baseline
```

## Security Considerations

### What This System Does
- ✅ Passively monitors network traffic
- ✅ Analyzes traffic patterns
- ✅ Generates alerts for suspicious activity
- ✅ Logs events for forensic analysis
- ✅ Recommends IPs for blocking

### What This System Does NOT Do
- ❌ Generate any network traffic
- ❌ Perform attacks or stress tests
- ❌ Automatically block IPs
- ❌ Modify network configuration
- ❌ Intercept or modify packets

## Deployment Considerations

### Requirements
- Python 3.8+
- Root/Administrator for live capture
- scapy library for packet capture

### Resource Usage
- Memory: ~100-500 MB depending on traffic volume
- CPU: Low for log analysis, moderate for live capture
- Storage: Log files grow with monitoring duration

### Recommended Setup
1. Deploy on a network tap or mirror port
2. Run as service with automatic restart
3. Configure log rotation
4. Set up alert forwarding to SIEM

## Future Enhancements

1. **Machine Learning:** Replace statistical baselines with ML models
2. **Distributed Detection:** Correlate across multiple sensors
3. **Real-time Dashboard:** Web interface for monitoring
4. **Integration:** SIEM/SOAR integration capabilities
5. **Geolocation:** IP geolocation for attack source analysis
