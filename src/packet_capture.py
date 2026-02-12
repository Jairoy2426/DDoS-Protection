"""
Packet Capture Module for DDoS Detection System
Made by Hercules

This module provides functionality to capture network packets or load
traffic data from log files for analysis. It extracts relevant features
for DDoS detection including source/destination IPs, protocols, and timestamps.

IMPORTANT: This module is for DEFENSIVE purposes only.
It captures and analyzes traffic - it does NOT generate or send any traffic.

Purpose: Educational and defensive security monitoring
"""

import time
import csv
import os
from collections import namedtuple
from typing import Generator, List, Optional, Callable
from datetime import datetime
import socket
import struct

# Try to import scapy for real packet capture
# Falls back to simulation mode if not available
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("Warning: scapy not available. Using simulation/log-based mode.")


# Named tuple for packet data structure
PacketInfo = namedtuple('PacketInfo', [
    'timestamp',      # Unix timestamp of packet capture
    'source_ip',      # Source IP address
    'dest_ip',        # Destination IP address
    'protocol',       # Protocol (TCP, UDP, ICMP, OTHER)
    'source_port',    # Source port (if applicable)
    'dest_port',      # Destination port (if applicable)
    'packet_size',    # Size of packet in bytes
    'flags'           # TCP flags or other relevant flags
])


class PacketCapture:
    """
    Captures and processes network packets for DDoS analysis.
    
    Supports multiple modes:
    - Live capture using scapy (requires root/admin privileges)
    - Log file parsing for offline analysis
    - Simulated traffic for testing (using sample data)
    
    This class is DEFENSIVE only - it observes and analyzes
    traffic but never generates or transmits packets.
    """
    
    def __init__(self, interface: Optional[str] = None):
        """
        Initialize the packet capture system.
        
        Args:
            interface: Network interface to capture on (None for default)
        """
        self.interface = interface
        self.packet_count = 0
        self.start_time = None
        self.callbacks: List[Callable] = []
        
    def add_callback(self, callback: Callable[[PacketInfo], None]) -> None:
        """
        Add a callback function to process captured packets.
        
        Args:
            callback: Function that receives PacketInfo objects
        """
        self.callbacks.append(callback)
    
    def _process_scapy_packet(self, packet) -> Optional[PacketInfo]:
        """
        Convert a scapy packet to our PacketInfo format.
        
        Args:
            packet: Raw scapy packet
            
        Returns:
            PacketInfo namedtuple or None if packet is not IP-based
        """
        if not packet.haslayer(IP):
            return None
        
        ip_layer = packet[IP]
        
        # Determine protocol
        if packet.haslayer(TCP):
            protocol = "TCP"
            source_port = packet[TCP].sport
            dest_port = packet[TCP].dport
            flags = str(packet[TCP].flags)
        elif packet.haslayer(UDP):
            protocol = "UDP"
            source_port = packet[UDP].sport
            dest_port = packet[UDP].dport
            flags = ""
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            source_port = 0
            dest_port = 0
            flags = f"type={packet[ICMP].type}"
        else:
            protocol = "OTHER"
            source_port = 0
            dest_port = 0
            flags = ""
        
        return PacketInfo(
            timestamp=time.time(),
            source_ip=ip_layer.src,
            dest_ip=ip_layer.dst,
            protocol=protocol,
            source_port=source_port,
            dest_port=dest_port,
            packet_size=len(packet),
            flags=flags
        )
    
    def capture_live(
        self,
        count: int = 0,
        timeout: Optional[int] = None,
        filter_str: str = "ip"
    ) -> Generator[PacketInfo, None, None]:
        """
        Capture live packets from network interface.
        
        REQUIRES: Root/Administrator privileges
        
        Args:
            count: Number of packets to capture (0 = unlimited)
            timeout: Capture timeout in seconds
            filter_str: BPF filter string (e.g., 'tcp port 80')
            
        Yields:
            PacketInfo objects for each captured packet
        """
        if not SCAPY_AVAILABLE:
            raise RuntimeError(
                "Live capture requires scapy. "
                "Install with: pip install scapy"
            )
        
        self.start_time = time.time()
        self.packet_count = 0
        
        def packet_handler(packet):
            """Internal handler for scapy packets."""
            packet_info = self._process_scapy_packet(packet)
            if packet_info:
                self.packet_count += 1
                # Call registered callbacks
                for callback in self.callbacks:
                    callback(packet_info)
                return packet_info
            return None
        
        print(f"Starting live capture on interface: {self.interface or 'default'}")
        print(f"Filter: {filter_str}")
        print("Press Ctrl+C to stop...")
        
        # Note: sniff() is blocking - packets are yielded via callback
        packets = sniff(
            iface=self.interface,
            filter=filter_str,
            count=count if count > 0 else None,
            timeout=timeout,
            prn=packet_handler,
            store=True
        )
        
        # Yield captured packets
        for pkt in packets:
            info = self._process_scapy_packet(pkt)
            if info:
                yield info
    
    def load_from_csv(
        self,
        filepath: str,
        limit: Optional[int] = None
    ) -> Generator[PacketInfo, None, None]:
        """
        Load packet data from a CSV log file.
        
        Expected CSV columns:
        timestamp, source_ip, dest_ip, protocol, source_port, 
        dest_port, packet_size, flags
        
        Args:
            filepath: Path to CSV file
            limit: Maximum number of records to load
            
        Yields:
            PacketInfo objects for each row
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Log file not found: {filepath}")
        
        self.start_time = time.time()
        self.packet_count = 0
        
        with open(filepath, 'r', newline='', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            
            for i, row in enumerate(reader):
                if limit and i >= limit:
                    break
                
                try:
                    packet_info = PacketInfo(
                        timestamp=float(row.get('timestamp', time.time())),
                        source_ip=row['source_ip'],
                        dest_ip=row['dest_ip'],
                        protocol=row.get('protocol', 'TCP'),
                        source_port=int(row.get('source_port', 0)),
                        dest_port=int(row.get('dest_port', 0)),
                        packet_size=int(row.get('packet_size', 64)),
                        flags=row.get('flags', '')
                    )
                    
                    self.packet_count += 1
                    
                    # Call registered callbacks
                    for callback in self.callbacks:
                        callback(packet_info)
                    
                    yield packet_info
                    
                except (KeyError, ValueError) as e:
                    print(f"Warning: Skipping malformed row {i}: {e}")
                    continue
    
    def simulate_traffic(
        self,
        duration_seconds: int = 60,
        packets_per_second: int = 100,
        include_attack_pattern: bool = False
    ) -> Generator[PacketInfo, None, None]:
        """
        Generate simulated traffic data for testing detection algorithms.
        
        This simulates RECEIVED traffic patterns for testing purposes.
        It does NOT send any actual network traffic.
        
        Args:
            duration_seconds: How long to simulate traffic
            packets_per_second: Normal traffic rate
            include_attack_pattern: Whether to include attack-like patterns
            
        Yields:
            PacketInfo objects simulating network traffic
        """
        import random
        
        self.start_time = time.time()
        self.packet_count = 0
        
        # Normal IP pool (simulated legitimate sources)
        normal_ips = [
            f"192.168.1.{i}" for i in range(1, 51)
        ]
        
        # Server IPs (destinations being protected)
        server_ips = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
        
        # Attack IPs (for simulating attack patterns)
        attack_ips = [
            f"203.0.113.{i}" for i in range(1, 101)
        ]
        
        protocols = ["TCP", "UDP", "ICMP"]
        common_ports = [80, 443, 22, 21, 25, 53, 8080]
        
        end_time = time.time() + duration_seconds
        sleep_interval = 1.0 / packets_per_second
        
        attack_start = time.time() + (duration_seconds * 0.4) if include_attack_pattern else None
        attack_end = time.time() + (duration_seconds * 0.6) if include_attack_pattern else None
        
        print(f"Simulating traffic for {duration_seconds} seconds...")
        if include_attack_pattern:
            print("Attack simulation will occur at 40-60% of duration")
        
        while time.time() < end_time:
            current_time = time.time()
            
            # Determine if we're in attack simulation phase
            in_attack_phase = (
                include_attack_pattern and 
                attack_start and 
                attack_end and
                attack_start <= current_time <= attack_end
            )
            
            if in_attack_phase:
                # Simulate attack traffic (high volume from few sources)
                num_packets = random.randint(10, 50)  # Burst of packets
                source_pool = attack_ips[:10]  # Limited source IPs
                protocol = random.choice(["TCP", "TCP", "TCP", "UDP", "ICMP"])
                
                # SYN flood simulation pattern
                flags = "S" if protocol == "TCP" else ""
            else:
                # Normal traffic
                num_packets = 1
                source_pool = normal_ips
                protocol = random.choice(protocols)
                flags = random.choice(["S", "A", "SA", "F", "P"]) if protocol == "TCP" else ""
            
            for _ in range(num_packets):
                packet_info = PacketInfo(
                    timestamp=current_time,
                    source_ip=random.choice(source_pool),
                    dest_ip=random.choice(server_ips),
                    protocol=protocol,
                    source_port=random.randint(1024, 65535),
                    dest_port=random.choice(common_ports),
                    packet_size=random.randint(40, 1500),
                    flags=flags
                )
                
                self.packet_count += 1
                
                # Call registered callbacks
                for callback in self.callbacks:
                    callback(packet_info)
                
                yield packet_info
            
            # Pace the simulation
            time.sleep(sleep_interval)
        
        print(f"Simulation complete. Generated {self.packet_count} packets.")
    
    def get_stats(self) -> dict:
        """
        Get capture statistics.
        
        Returns:
            Dictionary with capture statistics
        """
        elapsed = time.time() - self.start_time if self.start_time else 0
        return {
            'packet_count': self.packet_count,
            'elapsed_seconds': elapsed,
            'packets_per_second': self.packet_count / elapsed if elapsed > 0 else 0
        }


def create_sample_log_file(filepath: str, num_records: int = 1000) -> None:
    """
    Create a sample log file for testing.
    
    Args:
        filepath: Path to create the sample file
        num_records: Number of sample records to generate
    """
    import random
    
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    
    normal_ips = [f"192.168.1.{i}" for i in range(1, 51)]
    suspicious_ips = [f"203.0.113.{i}" for i in range(1, 20)]
    server_ips = ["10.0.0.1", "10.0.0.2"]
    protocols = ["TCP", "UDP", "ICMP"]
    
    base_time = time.time() - 3600  # Start an hour ago
    
    with open(filepath, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow([
            'timestamp', 'source_ip', 'dest_ip', 'protocol',
            'source_port', 'dest_port', 'packet_size', 'flags'
        ])
        
        for i in range(num_records):
            # Occasionally insert suspicious patterns
            if random.random() < 0.1:  # 10% suspicious traffic
                source_ip = random.choice(suspicious_ips)
                protocol = "TCP"
                flags = "S"  # SYN only (potential SYN flood)
            else:
                source_ip = random.choice(normal_ips)
                protocol = random.choice(protocols)
                flags = random.choice(["S", "A", "SA", "F", "P"]) if protocol == "TCP" else ""
            
            writer.writerow([
                base_time + (i * 0.1),  # 0.1 second intervals
                source_ip,
                random.choice(server_ips),
                protocol,
                random.randint(1024, 65535),
                random.choice([80, 443, 22, 53]),
                random.randint(40, 1500),
                flags
            ])
    
    print(f"Created sample log file: {filepath} with {num_records} records")


if __name__ == "__main__":
    # Demo: Create sample log and read it
    sample_path = "data/sample_logs.csv"
    create_sample_log_file(sample_path, 100)
    
    capture = PacketCapture()
    
    print("\nReading sample log file:")
    for i, packet in enumerate(capture.load_from_csv(sample_path, limit=5)):
        print(f"  {i+1}. {packet.source_ip} -> {packet.dest_ip} ({packet.protocol})")
    
    print(f"\nCapture stats: {capture.get_stats()}")
