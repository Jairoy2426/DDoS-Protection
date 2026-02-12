"""
Traffic Analyzer Module for DDoS Detection System
Made by Hercules

This module analyzes network traffic patterns to identify anomalies
that may indicate DDoS attacks. It maintains rolling time windows,
calculates traffic statistics, and establishes baseline behavior.

Key Features:
- Rolling time window analysis
- Per-IP traffic tracking
- Protocol distribution analysis
- Statistical baseline calculation
- Anomaly scoring

Purpose: Educational and defensive security monitoring
"""

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from datetime import datetime
import statistics
import math

# Import from local modules
try:
    from .packet_capture import PacketInfo
except ImportError:
    from packet_capture import PacketInfo


@dataclass
class TrafficStats:
    """Statistics for a single IP address within a time window."""
    packet_count: int = 0
    byte_count: int = 0
    tcp_count: int = 0
    udp_count: int = 0
    icmp_count: int = 0
    syn_count: int = 0  # TCP SYN packets (potential SYN flood indicator)
    unique_ports: set = field(default_factory=set)
    first_seen: float = 0.0
    last_seen: float = 0.0
    
    def get_rate(self) -> float:
        """Calculate packets per second for this IP."""
        duration = self.last_seen - self.first_seen
        if duration > 0:
            return self.packet_count / duration
        return self.packet_count


@dataclass
class BaselineStats:
    """Baseline traffic statistics for anomaly detection."""
    avg_packets_per_window: float = 0.0
    avg_bytes_per_window: float = 0.0
    avg_unique_ips: float = 0.0
    avg_requests_per_second: float = 0.0
    std_dev_packets: float = 0.0
    std_dev_rate: float = 0.0
    protocol_distribution: Dict[str, float] = field(default_factory=dict)
    sample_count: int = 0
    
    def is_established(self, min_samples: int = 10) -> bool:
        """Check if baseline has enough samples to be reliable."""
        return self.sample_count >= min_samples


class TrafficAnalyzer:
    """
    Analyzes network traffic patterns for anomaly detection.
    
    This class maintains:
    - Rolling time windows for traffic analysis
    - Per-IP statistics tracking
    - Baseline traffic patterns
    - Anomaly detection metrics
    
    Detection Approach:
    1. Threshold-based: Flag traffic exceeding fixed limits
    2. Statistical: Flag traffic deviating from baseline
    """
    
    def __init__(
        self,
        window_size_seconds: int = 10,
        max_windows: int = 60,
        baseline_learning_windows: int = 30
    ):
        """
        Initialize the traffic analyzer.
        
        Args:
            window_size_seconds: Duration of each analysis window
            max_windows: Maximum number of windows to retain
            baseline_learning_windows: Windows needed to establish baseline
        """
        self.window_size = window_size_seconds
        self.max_windows = max_windows
        self.baseline_learning_windows = baseline_learning_windows
        
        # Current window tracking
        self.current_window_start = time.time()
        self.window_packets: List[PacketInfo] = []
        
        # Per-IP statistics for current window
        self.ip_stats: Dict[str, TrafficStats] = defaultdict(TrafficStats)
        
        # Historical data for baseline calculation
        self.window_history: deque = deque(maxlen=max_windows)
        
        # Baseline statistics
        self.baseline = BaselineStats()
        
        # Aggregated metrics
        self.total_packets = 0
        self.total_bytes = 0
    
    def process_packet(self, packet: PacketInfo) -> Optional[Dict]:
        """
        Process a single packet and update statistics.
        
        Args:
            packet: PacketInfo namedtuple from packet capture
            
        Returns:
            Window summary if a window just completed, None otherwise
        """
        self.total_packets += 1
        self.total_bytes += packet.packet_size
        
        # Check if we need to rotate windows
        current_time = packet.timestamp
        if current_time - self.current_window_start >= self.window_size:
            window_summary = self._complete_window()
            self._start_new_window(current_time)
            self._update_packet_stats(packet)
            return window_summary
        
        self._update_packet_stats(packet)
        return None
    
    def _update_packet_stats(self, packet: PacketInfo) -> None:
        """Update statistics for a packet."""
        self.window_packets.append(packet)
        
        # Update per-IP statistics
        stats = self.ip_stats[packet.source_ip]
        stats.packet_count += 1
        stats.byte_count += packet.packet_size
        
        if stats.first_seen == 0:
            stats.first_seen = packet.timestamp
        stats.last_seen = packet.timestamp
        
        # Protocol tracking
        if packet.protocol == "TCP":
            stats.tcp_count += 1
            if "S" in packet.flags and "A" not in packet.flags:
                stats.syn_count += 1
        elif packet.protocol == "UDP":
            stats.udp_count += 1
        elif packet.protocol == "ICMP":
            stats.icmp_count += 1
        
        # Port tracking (for port scan detection)
        if packet.dest_port:
            stats.unique_ports.add(packet.dest_port)
    
    def _complete_window(self) -> Dict:
        """
        Complete the current window and generate summary.
        
        Returns:
            Dictionary containing window analysis results
        """
        window_duration = time.time() - self.current_window_start
        
        # Calculate window metrics
        total_packets = len(self.window_packets)
        total_bytes = sum(p.packet_size for p in self.window_packets)
        unique_ips = len(self.ip_stats)
        
        # Protocol distribution
        protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
        for packet in self.window_packets:
            protocol_counts[packet.protocol] = protocol_counts.get(packet.protocol, 0) + 1
        
        # Calculate rates
        packets_per_second = total_packets / window_duration if window_duration > 0 else 0
        
        # Top talkers (IPs with most packets)
        top_talkers = sorted(
            self.ip_stats.items(),
            key=lambda x: x[1].packet_count,
            reverse=True
        )[:10]
        
        # Generate IP-level analysis
        ip_analysis = []
        for ip, stats in self.ip_stats.items():
            ip_analysis.append({
                'ip': ip,
                'packet_count': stats.packet_count,
                'byte_count': stats.byte_count,
                'rate': stats.get_rate(),
                'syn_count': stats.syn_count,
                'syn_ratio': stats.syn_count / stats.tcp_count if stats.tcp_count > 0 else 0,
                'unique_ports': len(stats.unique_ports),
                'protocol_breakdown': {
                    'tcp': stats.tcp_count,
                    'udp': stats.udp_count,
                    'icmp': stats.icmp_count
                }
            })
        
        window_summary = {
            'window_start': self.current_window_start,
            'window_end': time.time(),
            'duration': window_duration,
            'total_packets': total_packets,
            'total_bytes': total_bytes,
            'unique_source_ips': unique_ips,
            'packets_per_second': packets_per_second,
            'protocol_distribution': protocol_counts,
            'top_talkers': [(ip, stats.packet_count) for ip, stats in top_talkers],
            'ip_analysis': ip_analysis
        }
        
        # Store in history for baseline calculation
        self.window_history.append({
            'packets': total_packets,
            'bytes': total_bytes,
            'unique_ips': unique_ips,
            'rate': packets_per_second,
            'protocols': protocol_counts.copy()
        })
        
        # Update baseline if still learning
        self._update_baseline()
        
        return window_summary
    
    def _start_new_window(self, start_time: float) -> None:
        """Start a new analysis window."""
        self.current_window_start = start_time
        self.window_packets = []
        self.ip_stats = defaultdict(TrafficStats)
    
    def _update_baseline(self) -> None:
        """Update baseline statistics from window history."""
        if len(self.window_history) < 3:
            return
        
        packets_list = [w['packets'] for w in self.window_history]
        rates_list = [w['rate'] for w in self.window_history]
        bytes_list = [w['bytes'] for w in self.window_history]
        ips_list = [w['unique_ips'] for w in self.window_history]
        
        self.baseline.avg_packets_per_window = statistics.mean(packets_list)
        self.baseline.avg_bytes_per_window = statistics.mean(bytes_list)
        self.baseline.avg_unique_ips = statistics.mean(ips_list)
        self.baseline.avg_requests_per_second = statistics.mean(rates_list)
        
        if len(packets_list) >= 2:
            self.baseline.std_dev_packets = statistics.stdev(packets_list)
            self.baseline.std_dev_rate = statistics.stdev(rates_list)
        
        # Calculate average protocol distribution
        protocol_totals = defaultdict(float)
        for w in self.window_history:
            total = sum(w['protocols'].values())
            if total > 0:
                for proto, count in w['protocols'].items():
                    protocol_totals[proto] += count / total
        
        for proto in protocol_totals:
            self.baseline.protocol_distribution[proto] = (
                protocol_totals[proto] / len(self.window_history)
            )
        
        self.baseline.sample_count = len(self.window_history)
    
    def calculate_anomaly_score(self, window_summary: Dict) -> Dict:
        """
        Calculate anomaly scores for a completed window.
        
        Uses multiple factors:
        - Deviation from baseline traffic rate
        - Unusual protocol distribution
        - Concentration of traffic from few IPs
        - High SYN packet ratios
        
        Args:
            window_summary: Summary from _complete_window()
            
        Returns:
            Dictionary with anomaly scores and indicators
        """
        scores = {
            'overall_score': 0.0,
            'rate_anomaly': 0.0,
            'volume_anomaly': 0.0,
            'concentration_anomaly': 0.0,
            'protocol_anomaly': 0.0,
            'syn_flood_indicator': 0.0,
            'is_anomalous': False,
            'indicators': []
        }
        
        # If baseline not established, use threshold-only approach
        if not self.baseline.is_established():
            return self._threshold_based_scoring(window_summary)
        
        # 1. Rate anomaly (deviation from baseline)
        if self.baseline.std_dev_rate > 0:
            rate_z_score = abs(
                window_summary['packets_per_second'] - self.baseline.avg_requests_per_second
            ) / self.baseline.std_dev_rate
            scores['rate_anomaly'] = min(rate_z_score / 3, 1.0)  # Normalize to 0-1
            
            if rate_z_score > 3:
                scores['indicators'].append(
                    f"Traffic rate {rate_z_score:.1f} std devs above normal"
                )
        
        # 2. Volume anomaly
        if self.baseline.std_dev_packets > 0:
            volume_z_score = abs(
                window_summary['total_packets'] - self.baseline.avg_packets_per_window
            ) / self.baseline.std_dev_packets
            scores['volume_anomaly'] = min(volume_z_score / 3, 1.0)
            
            if volume_z_score > 3:
                scores['indicators'].append(
                    f"Packet volume {volume_z_score:.1f} std devs above normal"
                )
        
        # 3. Traffic concentration (few IPs sending most traffic)
        if window_summary['ip_analysis']:
            top_ip_packets = sum(
                ip['packet_count'] for ip in window_summary['ip_analysis'][:3]
            )
            total = window_summary['total_packets']
            if total > 0:
                concentration = top_ip_packets / total
                if concentration > 0.7:  # Top 3 IPs > 70% of traffic
                    scores['concentration_anomaly'] = (concentration - 0.5) * 2
                    scores['indicators'].append(
                        f"Traffic highly concentrated: top 3 IPs = {concentration*100:.1f}%"
                    )
        
        # 4. Protocol distribution anomaly
        if self.baseline.protocol_distribution:
            protocol_diff = 0
            current_total = sum(window_summary['protocol_distribution'].values())
            if current_total > 0:
                for proto, baseline_ratio in self.baseline.protocol_distribution.items():
                    current_ratio = (
                        window_summary['protocol_distribution'].get(proto, 0) / current_total
                    )
                    protocol_diff += abs(current_ratio - baseline_ratio)
                
                scores['protocol_anomaly'] = min(protocol_diff, 1.0)
                
                if protocol_diff > 0.5:
                    scores['indicators'].append(
                        f"Unusual protocol distribution (diff: {protocol_diff:.2f})"
                    )
        
        # 5. SYN flood indicator
        total_syn = 0
        total_tcp = 0
        for ip_data in window_summary['ip_analysis']:
            total_syn += ip_data.get('syn_count', 0)
            total_tcp += ip_data['protocol_breakdown'].get('tcp', 0)
        
        if total_tcp > 0:
            syn_ratio = total_syn / total_tcp
            if syn_ratio > 0.8:  # >80% SYN packets is suspicious
                scores['syn_flood_indicator'] = syn_ratio
                scores['indicators'].append(
                    f"High SYN packet ratio: {syn_ratio*100:.1f}%"
                )
        
        # Calculate overall score (weighted average)
        scores['overall_score'] = (
            scores['rate_anomaly'] * 0.3 +
            scores['volume_anomaly'] * 0.25 +
            scores['concentration_anomaly'] * 0.2 +
            scores['protocol_anomaly'] * 0.1 +
            scores['syn_flood_indicator'] * 0.15
        )
        
        # Determine if anomalous (threshold: 0.5)
        scores['is_anomalous'] = scores['overall_score'] > 0.5
        
        return scores
    
    def _threshold_based_scoring(self, window_summary: Dict) -> Dict:
        """
        Fallback scoring when baseline not established.
        Uses fixed thresholds for detection.
        """
        scores = {
            'overall_score': 0.0,
            'rate_anomaly': 0.0,
            'volume_anomaly': 0.0,
            'concentration_anomaly': 0.0,
            'protocol_anomaly': 0.0,
            'syn_flood_indicator': 0.0,
            'is_anomalous': False,
            'indicators': ['Using threshold-based detection (baseline not established)']
        }
        
        # Threshold values (configurable)
        RATE_THRESHOLD = 1000  # packets per second
        PACKET_THRESHOLD = 10000  # packets per window
        
        # Rate check
        if window_summary['packets_per_second'] > RATE_THRESHOLD:
            scores['rate_anomaly'] = min(
                window_summary['packets_per_second'] / RATE_THRESHOLD - 1, 1.0
            )
            scores['indicators'].append(
                f"Rate exceeds threshold: {window_summary['packets_per_second']:.0f} > {RATE_THRESHOLD}"
            )
        
        # Volume check
        if window_summary['total_packets'] > PACKET_THRESHOLD:
            scores['volume_anomaly'] = min(
                window_summary['total_packets'] / PACKET_THRESHOLD - 1, 1.0
            )
            scores['indicators'].append(
                f"Volume exceeds threshold: {window_summary['total_packets']} > {PACKET_THRESHOLD}"
            )
        
        scores['overall_score'] = max(scores['rate_anomaly'], scores['volume_anomaly'])
        scores['is_anomalous'] = scores['overall_score'] > 0.5
        
        return scores
    
    def get_current_stats(self) -> Dict:
        """Get current window statistics without completing the window."""
        elapsed = time.time() - self.current_window_start
        return {
            'window_elapsed': elapsed,
            'current_packets': len(self.window_packets),
            'current_ips': len(self.ip_stats),
            'current_rate': len(self.window_packets) / elapsed if elapsed > 0 else 0,
            'baseline_established': self.baseline.is_established(),
            'baseline_samples': self.baseline.sample_count,
            'total_packets_analyzed': self.total_packets
        }
    
    def get_baseline_summary(self) -> Dict:
        """Get current baseline statistics."""
        return {
            'avg_packets_per_window': self.baseline.avg_packets_per_window,
            'avg_rate': self.baseline.avg_requests_per_second,
            'std_dev_packets': self.baseline.std_dev_packets,
            'std_dev_rate': self.baseline.std_dev_rate,
            'protocol_distribution': self.baseline.protocol_distribution,
            'sample_count': self.baseline.sample_count,
            'is_established': self.baseline.is_established()
        }


if __name__ == "__main__":
    # Demo the analyzer
    from packet_capture import PacketInfo
    import random
    
    analyzer = TrafficAnalyzer(window_size_seconds=2, max_windows=10)
    
    print("Traffic Analyzer Demo")
    print("=" * 50)
    
    # Simulate some packets
    start_time = time.time()
    for i in range(100):
        packet = PacketInfo(
            timestamp=start_time + (i * 0.05),
            source_ip=f"192.168.1.{random.randint(1, 20)}",
            dest_ip="10.0.0.1",
            protocol=random.choice(["TCP", "UDP", "ICMP"]),
            source_port=random.randint(1024, 65535),
            dest_port=random.choice([80, 443]),
            packet_size=random.randint(40, 1500),
            flags="S" if random.random() > 0.7 else "A"
        )
        
        result = analyzer.process_packet(packet)
        if result:
            print(f"\nWindow completed: {result['total_packets']} packets, "
                  f"{result['packets_per_second']:.1f} pps")
            
            scores = analyzer.calculate_anomaly_score(result)
            print(f"Anomaly score: {scores['overall_score']:.2f}")
            if scores['indicators']:
                for indicator in scores['indicators']:
                    print(f"  - {indicator}")
    
    print("\n" + "=" * 50)
    print("Current stats:", analyzer.get_current_stats())
    print("Baseline:", analyzer.get_baseline_summary())
