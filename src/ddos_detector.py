"""
DDoS Detector - Main Detection Module
Made by Hercules

This is the main orchestration module for the DDoS Detection System.
It integrates packet capture, traffic analysis, and logging to provide
comprehensive DDoS attack detection capabilities.

IMPORTANT: This is a DEFENSIVE security tool only.
It analyzes traffic to detect attacks - it does NOT generate attacks.

Detection capabilities:
- SYN Flood detection
- UDP Flood detection  
- ICMP Flood detection
- HTTP/Application layer floods
- Amplification attacks
- Slowloris-style attacks

Purpose: Educational and defensive security monitoring
"""

import sys
import time
import signal
import argparse
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional, Set
from dataclasses import dataclass, field

# Import local modules
try:
    from .packet_capture import PacketCapture, PacketInfo, create_sample_log_file
    from .traffic_analyzer import TrafficAnalyzer
    from .logger import DDoSLogger, AlertLevel, get_logger
except ImportError:
    from packet_capture import PacketCapture, PacketInfo, create_sample_log_file
    from traffic_analyzer import TrafficAnalyzer
    from logger import DDoSLogger, AlertLevel, get_logger


@dataclass
class DetectionThresholds:
    """Configurable thresholds for DDoS detection."""
    
    # Rate-based thresholds
    packets_per_second_warning: int = 500
    packets_per_second_critical: int = 1000
    
    # Per-IP thresholds
    packets_per_ip_warning: int = 100
    packets_per_ip_critical: int = 500
    
    # SYN flood thresholds
    syn_ratio_warning: float = 0.7  # 70% SYN packets
    syn_ratio_critical: float = 0.9  # 90% SYN packets
    
    # Connection thresholds
    new_connections_per_second_warning: int = 50
    new_connections_per_second_critical: int = 200
    
    # ICMP flood thresholds
    icmp_packets_per_second_warning: int = 100
    icmp_packets_per_second_critical: int = 500
    
    # UDP flood thresholds
    udp_packets_per_second_warning: int = 200
    udp_packets_per_second_critical: int = 1000
    
    # Anomaly score thresholds
    anomaly_score_warning: float = 0.4
    anomaly_score_critical: float = 0.7
    
    # Statistical thresholds
    std_dev_multiplier_warning: float = 2.0
    std_dev_multiplier_critical: float = 3.0


@dataclass
class AttackEvent:
    """Represents a detected attack event."""
    event_id: str
    attack_type: str
    severity: str  # WARNING, ALERT, CRITICAL
    source_ips: Set[str]
    start_time: float
    end_time: Optional[float] = None
    peak_rate: float = 0.0
    total_packets: int = 0
    metrics: Dict = field(default_factory=dict)
    is_active: bool = True


class DDoSDetector:
    """
    Main DDoS Detection System orchestrator.
    
    Combines packet capture, traffic analysis, and alerting
    to detect and report potential DDoS attacks.
    
    Detection Methods:
    1. Threshold-based: Fixed limits on traffic rates
    2. Statistical: Deviation from baseline patterns
    3. Behavioral: Pattern matching for known attack signatures
    
    This is a DEFENSIVE tool - it only observes and analyzes
    network traffic, it does NOT generate or modify traffic.
    """
    
    def __init__(
        self,
        thresholds: Optional[DetectionThresholds] = None,
        window_size: int = 10,
        interface: Optional[str] = None,
        log_dir: str = "logs"
    ):
        """
        Initialize the DDoS Detector.
        
        Args:
            thresholds: Detection thresholds configuration
            window_size: Analysis window size in seconds
            interface: Network interface for live capture
            log_dir: Directory for log files
        """
        self.thresholds = thresholds or DetectionThresholds()
        self.capture = PacketCapture(interface=interface)
        self.analyzer = TrafficAnalyzer(window_size_seconds=window_size)
        self.logger = get_logger(log_dir=log_dir)
        
        # Tracking state
        self.is_running = False
        self.start_time = None
        self.total_alerts = 0
        self.active_events: Dict[str, AttackEvent] = {}
        self.event_history: List[AttackEvent] = []
        self.blocked_ips: Set[str] = set()  # For logging only - no actual blocking
        self.suspicious_ips: Dict[str, int] = defaultdict(int)  # Strike counter
        
        # Event ID counter
        self._event_counter = 0
        
        # Setup signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _signal_handler(self, signum, frame):
        """Handle shutdown signals gracefully."""
        print("\nShutdown signal received...")
        self.stop()
    
    def _generate_event_id(self) -> str:
        """Generate a unique event ID."""
        self._event_counter += 1
        return f"EVT-{datetime.now().strftime('%Y%m%d%H%M%S')}-{self._event_counter:04d}"
    
    def _check_thresholds(
        self,
        window_summary: Dict,
        anomaly_scores: Dict
    ) -> List[Dict]:
        """
        Check various thresholds and generate alerts.
        
        Args:
            window_summary: Analysis window summary
            anomaly_scores: Calculated anomaly scores
            
        Returns:
            List of alert dictionaries
        """
        alerts = []
        
        # 1. Overall rate threshold
        rate = window_summary['packets_per_second']
        if rate > self.thresholds.packets_per_second_critical:
            alerts.append({
                'type': 'HIGH_TRAFFIC_RATE',
                'severity': AlertLevel.CRITICAL,
                'message': f"Critical traffic rate: {rate:.0f} pps",
                'metrics': {'rate': rate, 'threshold': self.thresholds.packets_per_second_critical}
            })
        elif rate > self.thresholds.packets_per_second_warning:
            alerts.append({
                'type': 'HIGH_TRAFFIC_RATE',
                'severity': AlertLevel.WARNING,
                'message': f"Elevated traffic rate: {rate:.0f} pps",
                'metrics': {'rate': rate, 'threshold': self.thresholds.packets_per_second_warning}
            })
        
        # 2. Per-IP analysis
        for ip_data in window_summary['ip_analysis']:
            ip = ip_data['ip']
            packet_count = ip_data['packet_count']
            ip_rate = ip_data['rate']
            
            # Check per-IP packet count
            if packet_count > self.thresholds.packets_per_ip_critical:
                alerts.append({
                    'type': 'HIGH_IP_TRAFFIC',
                    'severity': AlertLevel.CRITICAL,
                    'source_ip': ip,
                    'message': f"Critical traffic from {ip}: {packet_count} packets",
                    'metrics': {'packets': packet_count, 'rate': ip_rate}
                })
                self.suspicious_ips[ip] += 2
            elif packet_count > self.thresholds.packets_per_ip_warning:
                alerts.append({
                    'type': 'HIGH_IP_TRAFFIC',
                    'severity': AlertLevel.WARNING,
                    'source_ip': ip,
                    'message': f"Elevated traffic from {ip}: {packet_count} packets",
                    'metrics': {'packets': packet_count, 'rate': ip_rate}
                })
                self.suspicious_ips[ip] += 1
            
            # 3. SYN flood detection
            syn_ratio = ip_data.get('syn_ratio', 0)
            syn_count = ip_data.get('syn_count', 0)
            
            if syn_count > 10:  # Minimum SYN packets to consider
                if syn_ratio > self.thresholds.syn_ratio_critical:
                    alerts.append({
                        'type': 'SYN_FLOOD',
                        'severity': AlertLevel.CRITICAL,
                        'source_ip': ip,
                        'message': f"SYN flood detected from {ip}: {syn_ratio*100:.1f}% SYN",
                        'metrics': {'syn_count': syn_count, 'syn_ratio': syn_ratio}
                    })
                    self.suspicious_ips[ip] += 3
                elif syn_ratio > self.thresholds.syn_ratio_warning:
                    alerts.append({
                        'type': 'SYN_FLOOD',
                        'severity': AlertLevel.WARNING,
                        'source_ip': ip,
                        'message': f"Potential SYN flood from {ip}: {syn_ratio*100:.1f}% SYN",
                        'metrics': {'syn_count': syn_count, 'syn_ratio': syn_ratio}
                    })
                    self.suspicious_ips[ip] += 1
        
        # 4. Protocol-specific checks
        protocols = window_summary['protocol_distribution']
        duration = window_summary['duration']
        
        # ICMP flood
        icmp_rate = protocols.get('ICMP', 0) / duration if duration > 0 else 0
        if icmp_rate > self.thresholds.icmp_packets_per_second_critical:
            alerts.append({
                'type': 'ICMP_FLOOD',
                'severity': AlertLevel.CRITICAL,
                'message': f"ICMP flood detected: {icmp_rate:.0f} pps",
                'metrics': {'icmp_rate': icmp_rate}
            })
        elif icmp_rate > self.thresholds.icmp_packets_per_second_warning:
            alerts.append({
                'type': 'ICMP_FLOOD',
                'severity': AlertLevel.WARNING,
                'message': f"Elevated ICMP traffic: {icmp_rate:.0f} pps",
                'metrics': {'icmp_rate': icmp_rate}
            })
        
        # UDP flood
        udp_rate = protocols.get('UDP', 0) / duration if duration > 0 else 0
        if udp_rate > self.thresholds.udp_packets_per_second_critical:
            alerts.append({
                'type': 'UDP_FLOOD',
                'severity': AlertLevel.CRITICAL,
                'message': f"UDP flood detected: {udp_rate:.0f} pps",
                'metrics': {'udp_rate': udp_rate}
            })
        elif udp_rate > self.thresholds.udp_packets_per_second_warning:
            alerts.append({
                'type': 'UDP_FLOOD',
                'severity': AlertLevel.WARNING,
                'message': f"Elevated UDP traffic: {udp_rate:.0f} pps",
                'metrics': {'udp_rate': udp_rate}
            })
        
        # 5. Anomaly score based alerts
        if anomaly_scores['is_anomalous']:
            score = anomaly_scores['overall_score']
            if score > self.thresholds.anomaly_score_critical:
                alerts.append({
                    'type': 'ANOMALY_DETECTED',
                    'severity': AlertLevel.CRITICAL,
                    'message': f"Critical anomaly detected (score: {score:.2f})",
                    'metrics': anomaly_scores
                })
            elif score > self.thresholds.anomaly_score_warning:
                alerts.append({
                    'type': 'ANOMALY_DETECTED',
                    'severity': AlertLevel.ALERT,
                    'message': f"Anomaly detected (score: {score:.2f})",
                    'metrics': anomaly_scores
                })
        
        return alerts
    
    def _process_alerts(self, alerts: List[Dict]) -> None:
        """
        Process and log alerts, manage attack events.
        
        Args:
            alerts: List of alert dictionaries
        """
        for alert in alerts:
            self.total_alerts += 1
            
            source_ip = alert.get('source_ip', 'multiple')
            
            # Log the alert
            self.logger.log_alert(
                level=alert['severity'],
                source_ip=source_ip,
                alert_type=alert['type'],
                details=alert['message'],
                metrics=alert.get('metrics')
            )
            
            # Create or update attack event
            event_key = f"{alert['type']}_{source_ip}"
            
            if event_key in self.active_events:
                # Update existing event
                event = self.active_events[event_key]
                event.total_packets += alert.get('metrics', {}).get('packets', 0)
                rate = alert.get('metrics', {}).get('rate', 0)
                if rate > event.peak_rate:
                    event.peak_rate = rate
                if source_ip != 'multiple':
                    event.source_ips.add(source_ip)
            else:
                # Create new event
                event = AttackEvent(
                    event_id=self._generate_event_id(),
                    attack_type=alert['type'],
                    severity=alert['severity'].value,
                    source_ips={source_ip} if source_ip != 'multiple' else set(),
                    start_time=time.time(),
                    peak_rate=alert.get('metrics', {}).get('rate', 0),
                    total_packets=alert.get('metrics', {}).get('packets', 0),
                    metrics=alert.get('metrics', {})
                )
                self.active_events[event_key] = event
        
        # Check for IPs that should be flagged for blocking (logging only)
        for ip, strikes in list(self.suspicious_ips.items()):
            if strikes >= 5 and ip not in self.blocked_ips:
                self.blocked_ips.add(ip)
                self.logger.log_alert(
                    level=AlertLevel.CRITICAL,
                    source_ip=ip,
                    alert_type="BLOCK_RECOMMENDED",
                    details=f"IP {ip} recommended for blocking (strikes: {strikes})",
                    metrics={'strikes': strikes}
                )
    
    def _on_packet(self, packet: PacketInfo) -> None:
        """
        Callback for each captured packet.
        
        Args:
            packet: Captured packet information
        """
        # Process through analyzer
        window_summary = self.analyzer.process_packet(packet)
        
        if window_summary:
            # Window completed - perform analysis
            anomaly_scores = self.analyzer.calculate_anomaly_score(window_summary)
            
            # Check thresholds and generate alerts
            alerts = self._check_thresholds(window_summary, anomaly_scores)
            
            if alerts:
                self._process_alerts(alerts)
            else:
                # Log normal traffic summary periodically
                self.logger.logger.debug(
                    f"Window summary: {window_summary['total_packets']} packets, "
                    f"{window_summary['packets_per_second']:.1f} pps, "
                    f"{window_summary['unique_source_ips']} unique IPs"
                )
            
            # Update baseline status
            if not self.analyzer.baseline.is_established():
                remaining = (
                    self.analyzer.baseline_learning_windows - 
                    self.analyzer.baseline.sample_count
                )
                if remaining > 0 and window_summary['total_packets'] > 0:
                    self.logger.logger.info(
                        f"Baseline learning: {remaining} more windows needed"
                    )
    
    def run_live(
        self,
        duration: Optional[int] = None,
        packet_filter: str = "ip"
    ) -> None:
        """
        Run live packet capture and detection.
        
        REQUIRES: Root/Administrator privileges for packet capture.
        
        Args:
            duration: Capture duration in seconds (None = unlimited)
            packet_filter: BPF filter for packet capture
        """
        self.is_running = True
        self.start_time = time.time()
        
        self.logger.log_detection_start(
            interface=self.capture.interface or "default"
        )
        
        # Register callback
        self.capture.add_callback(self._on_packet)
        
        try:
            # Start live capture
            for packet in self.capture.capture_live(
                timeout=duration,
                filter_str=packet_filter
            ):
                if not self.is_running:
                    break
        except PermissionError:
            self.logger.logger.error(
                "Permission denied. Live capture requires root/admin privileges."
            )
        except Exception as e:
            self.logger.logger.error(f"Capture error: {e}")
        finally:
            self.stop()
    
    def run_from_log(self, log_file: str, limit: Optional[int] = None) -> None:
        """
        Run detection on a log file (offline analysis).
        
        Args:
            log_file: Path to CSV log file
            limit: Maximum number of records to process
        """
        self.is_running = True
        self.start_time = time.time()
        
        self.logger.log_detection_start(interface=f"file:{log_file}")
        
        try:
            for packet in self.capture.load_from_csv(log_file, limit=limit):
                if not self.is_running:
                    break
                self._on_packet(packet)
            
            # Process any remaining packets in the current window
            current_stats = self.analyzer.get_current_stats()
            if current_stats['current_packets'] > 0:
                self.logger.logger.info(
                    f"Final partial window: {current_stats['current_packets']} packets"
                )
        
        except FileNotFoundError:
            self.logger.logger.error(f"Log file not found: {log_file}")
        except Exception as e:
            self.logger.logger.error(f"Processing error: {e}")
        finally:
            self.stop()
    
    def run_simulation(
        self,
        duration: int = 60,
        packets_per_second: int = 100,
        include_attack: bool = True
    ) -> None:
        """
        Run detection on simulated traffic (for testing).
        
        Args:
            duration: Simulation duration in seconds
            packets_per_second: Normal traffic rate
            include_attack: Whether to include attack patterns
        """
        self.is_running = True
        self.start_time = time.time()
        
        self.logger.log_detection_start(interface="simulation")
        
        if include_attack:
            self.logger.logger.info(
                "Attack simulation enabled - attack pattern will occur at 40-60% of duration"
            )
        
        try:
            for packet in self.capture.simulate_traffic(
                duration_seconds=duration,
                packets_per_second=packets_per_second,
                include_attack_pattern=include_attack
            ):
                if not self.is_running:
                    break
                self._on_packet(packet)
        
        except Exception as e:
            self.logger.logger.error(f"Simulation error: {e}")
        finally:
            self.stop()
    
    def stop(self) -> None:
        """Stop the detector and generate final summary."""
        if not self.is_running:
            return
        
        self.is_running = False
        
        # Close any active events
        for event in self.active_events.values():
            event.is_active = False
            event.end_time = time.time()
            self.event_history.append(event)
        
        # Calculate statistics
        duration = time.time() - self.start_time if self.start_time else 0
        capture_stats = self.capture.get_stats()
        
        # Log summary
        self.logger.log_summary(
            total_packets=capture_stats['packet_count'],
            total_alerts=self.total_alerts,
            unique_sources=len(self.suspicious_ips),
            duration_seconds=duration
        )
        
        # Log recommended blocks
        if self.blocked_ips:
            self.logger.logger.info(
                f"IPs recommended for blocking: {', '.join(self.blocked_ips)}"
            )
        
        # Log attack event summary
        if self.event_history:
            self.logger.logger.info(f"Total attack events detected: {len(self.event_history)}")
            for event in self.event_history:
                self.logger.logger.info(
                    f"  - {event.event_id}: {event.attack_type} "
                    f"(severity: {event.severity}, packets: {event.total_packets})"
                )
        
        self.logger.log_detection_stop(reason="Monitoring session ended")
    
    def get_status(self) -> Dict:
        """Get current detector status."""
        return {
            'is_running': self.is_running,
            'uptime': time.time() - self.start_time if self.start_time else 0,
            'total_packets': self.analyzer.total_packets,
            'total_alerts': self.total_alerts,
            'active_events': len(self.active_events),
            'blocked_ips': len(self.blocked_ips),
            'baseline_established': self.analyzer.baseline.is_established()
        }


def main():
    """Main entry point for CLI execution."""
    parser = argparse.ArgumentParser(
        description="DDoS Detection System - Network Traffic Analyzer",
        epilog="This tool is for DEFENSIVE purposes only. It detects attacks, does NOT generate them."
    )
    
    parser.add_argument(
        'mode',
        choices=['live', 'log', 'simulate', 'demo'],
        help="Detection mode: live (capture), log (file), simulate (test), demo (quick test)"
    )
    
    parser.add_argument(
        '-i', '--interface',
        help="Network interface for live capture"
    )
    
    parser.add_argument(
        '-f', '--file',
        help="Log file path for log mode"
    )
    
    parser.add_argument(
        '-d', '--duration',
        type=int,
        default=60,
        help="Duration in seconds (default: 60)"
    )
    
    parser.add_argument(
        '-w', '--window',
        type=int,
        default=10,
        help="Analysis window size in seconds (default: 10)"
    )
    
    parser.add_argument(
        '--no-attack',
        action='store_true',
        help="Disable attack simulation in simulate mode"
    )
    
    parser.add_argument(
        '-l', '--log-dir',
        default='logs',
        help="Log directory (default: logs)"
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help="Enable verbose output"
    )
    
    args = parser.parse_args()
    
    # Create detector instance
    detector = DDoSDetector(
        window_size=args.window,
        interface=args.interface,
        log_dir=args.log_dir
    )
    
    print("=" * 60)
    print("DDoS Detection System")
    print("Educational and Defensive Security Tool")
    print("=" * 60)
    print()
    
    if args.mode == 'live':
        if not args.interface:
            print("Note: Using default network interface")
        print("Starting live capture mode...")
        print("Press Ctrl+C to stop")
        print()
        detector.run_live(duration=args.duration)
    
    elif args.mode == 'log':
        if not args.file:
            print("Error: Log file required for log mode (-f/--file)")
            sys.exit(1)
        print(f"Analyzing log file: {args.file}")
        detector.run_from_log(args.file)
    
    elif args.mode == 'simulate':
        print(f"Running traffic simulation for {args.duration} seconds...")
        detector.run_simulation(
            duration=args.duration,
            include_attack=not args.no_attack
        )
    
    elif args.mode == 'demo':
        # Create sample log and analyze it
        sample_file = "data/sample_logs.csv"
        print("Creating sample log file...")
        create_sample_log_file(sample_file, num_records=500)
        print(f"Analyzing sample data: {sample_file}")
        detector.run_from_log(sample_file)
    
    print()
    print("Detection complete. Check logs for detailed results.")


if __name__ == "__main__":
    main()
