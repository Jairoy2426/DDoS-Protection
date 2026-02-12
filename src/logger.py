"""
Logger Module for DDoS Detection System
Made by Hercules

This module provides centralized logging functionality for the detection system.
It handles both console output and file logging with appropriate formatting
for security events and traffic analysis.

Purpose: Educational and defensive security monitoring
"""

import logging
import os
from datetime import datetime
from typing import Optional
from enum import Enum


class AlertLevel(Enum):
    """Enumeration of alert severity levels for DDoS detection."""
    INFO = "INFO"
    WARNING = "WARNING"
    ALERT = "ALERT"
    CRITICAL = "CRITICAL"


class DDoSLogger:
    """
    Centralized logger for DDoS detection system.
    
    Provides structured logging for:
    - Normal traffic patterns
    - Suspicious activity alerts
    - Attack detection events
    - System status updates
    """
    
    def __init__(
        self,
        log_dir: str = "logs",
        log_file: str = "ddos_detection.log",
        console_output: bool = True,
        log_level: int = logging.DEBUG
    ):
        """
        Initialize the DDoS logger.
        
        Args:
            log_dir: Directory to store log files
            log_file: Name of the log file
            console_output: Whether to also print to console
            log_level: Minimum logging level
        """
        self.log_dir = log_dir
        self.log_file = log_file
        self.console_output = console_output
        
        # Create logs directory if it doesn't exist
        if not os.path.exists(log_dir):
            os.makedirs(log_dir)
        
        # Configure the main logger
        self.logger = logging.getLogger("DDoSDetector")
        self.logger.setLevel(log_level)
        
        # Prevent duplicate handlers
        if not self.logger.handlers:
            # File handler for persistent logging
            file_handler = logging.FileHandler(
                os.path.join(log_dir, log_file),
                encoding='utf-8'
            )
            file_handler.setLevel(log_level)
            file_format = logging.Formatter(
                '%(asctime)s | %(levelname)-8s | %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            file_handler.setFormatter(file_format)
            self.logger.addHandler(file_handler)
            
            # Console handler for real-time monitoring
            if console_output:
                console_handler = logging.StreamHandler()
                console_handler.setLevel(log_level)
                console_format = logging.Formatter(
                    '%(asctime)s | %(levelname)-8s | %(message)s',
                    datefmt='%H:%M:%S'
                )
                console_handler.setFormatter(console_format)
                self.logger.addHandler(console_handler)
    
    def log_traffic(
        self,
        source_ip: str,
        dest_ip: str,
        protocol: str,
        packet_count: int,
        requests_per_second: float
    ) -> None:
        """
        Log normal traffic information.
        
        Args:
            source_ip: Source IP address
            dest_ip: Destination IP address
            protocol: Protocol type (TCP, UDP, ICMP)
            packet_count: Number of packets
            requests_per_second: Current request rate
        """
        self.logger.debug(
            f"TRAFFIC | {source_ip} -> {dest_ip} | "
            f"Protocol: {protocol} | Packets: {packet_count} | "
            f"Rate: {requests_per_second:.2f} req/s"
        )
    
    def log_alert(
        self,
        level: AlertLevel,
        source_ip: str,
        alert_type: str,
        details: str,
        metrics: Optional[dict] = None
    ) -> None:
        """
        Log a security alert.
        
        Args:
            level: Severity level of the alert
            source_ip: IP address triggering the alert
            alert_type: Type of attack detected
            details: Human-readable description
            metrics: Additional metrics dictionary
        """
        metrics_str = ""
        if metrics:
            metrics_str = " | Metrics: " + ", ".join(
                f"{k}={v}" for k, v in metrics.items()
            )
        
        message = (
            f"[{level.value}] {alert_type} | "
            f"Source: {source_ip} | {details}{metrics_str}"
        )
        
        if level == AlertLevel.INFO:
            self.logger.info(message)
        elif level == AlertLevel.WARNING:
            self.logger.warning(message)
        elif level == AlertLevel.ALERT:
            self.logger.warning(f"⚠️  {message}")
        elif level == AlertLevel.CRITICAL:
            self.logger.critical(f"🚨 {message}")
    
    def log_baseline_update(
        self,
        avg_packets: float,
        avg_rate: float,
        std_dev: float
    ) -> None:
        """
        Log baseline traffic statistics update.
        
        Args:
            avg_packets: Average packets per window
            avg_rate: Average requests per second
            std_dev: Standard deviation of traffic
        """
        self.logger.info(
            f"BASELINE UPDATE | Avg Packets: {avg_packets:.2f} | "
            f"Avg Rate: {avg_rate:.2f} req/s | StdDev: {std_dev:.2f}"
        )
    
    def log_detection_start(self, interface: str = "all") -> None:
        """Log the start of DDoS detection monitoring."""
        self.logger.info("=" * 60)
        self.logger.info("DDoS DETECTION SYSTEM STARTED")
        self.logger.info(f"Monitoring interface: {interface}")
        self.logger.info("=" * 60)
    
    def log_detection_stop(self, reason: str = "User requested") -> None:
        """Log the stop of DDoS detection monitoring."""
        self.logger.info("=" * 60)
        self.logger.info(f"DDoS DETECTION SYSTEM STOPPED | Reason: {reason}")
        self.logger.info("=" * 60)
    
    def log_summary(
        self,
        total_packets: int,
        total_alerts: int,
        unique_sources: int,
        duration_seconds: float
    ) -> None:
        """
        Log a summary of detection session.
        
        Args:
            total_packets: Total packets analyzed
            total_alerts: Number of alerts generated
            unique_sources: Number of unique source IPs
            duration_seconds: Duration of monitoring session
        """
        self.logger.info("-" * 60)
        self.logger.info("SESSION SUMMARY")
        self.logger.info(f"  Total Packets Analyzed: {total_packets}")
        self.logger.info(f"  Alerts Generated: {total_alerts}")
        self.logger.info(f"  Unique Source IPs: {unique_sources}")
        self.logger.info(f"  Monitoring Duration: {duration_seconds:.2f}s")
        self.logger.info("-" * 60)


def get_logger(
    log_dir: str = "logs",
    console_output: bool = True
) -> DDoSLogger:
    """
    Factory function to get a configured DDoS logger instance.
    
    Args:
        log_dir: Directory for log files
        console_output: Whether to enable console output
        
    Returns:
        Configured DDoSLogger instance
    """
    return DDoSLogger(log_dir=log_dir, console_output=console_output)


if __name__ == "__main__":
    # Test the logger functionality
    logger = get_logger()
    
    logger.log_detection_start("eth0")
    logger.log_traffic("192.168.1.100", "10.0.0.1", "TCP", 50, 25.5)
    logger.log_alert(
        AlertLevel.WARNING,
        "192.168.1.100",
        "HIGH_RATE",
        "Request rate exceeds threshold",
        {"rate": 500, "threshold": 100}
    )
    logger.log_baseline_update(150.0, 30.5, 12.3)
    logger.log_summary(10000, 5, 25, 300.0)
    logger.log_detection_stop()
