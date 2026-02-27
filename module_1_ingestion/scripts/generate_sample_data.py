#!/usr/bin/env python3
"""
Sample Data Generator for Module 1 Data Ingestion Layer.

Generates synthetic CSV files matching CICIDS2017 schema structures
for testing the ingestion pipeline without real attack data.

Features:
- Realistic IP distributions
- Attack pattern simulation
- CICIDS2017-compatible column names
- Configurable dataset sizes

Why This Approach:
- Real CICIDS2017 data requires large downloads
- Synthetic data enables rapid testing iteration
- Attack patterns test anomaly detection logic
- Consistent test data for CI/CD pipelines

Usage:
    python generate_sample_data.py
    python generate_sample_data.py --rows 1000 --output custom_dir/
"""

import argparse
import csv
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List

# Attempt to import Faker for more realistic data, fallback to basic generation
try:
    from faker import Faker
    fake = Faker()
    HAS_FAKER = True
except ImportError:
    HAS_FAKER = False


def random_ip() -> str:
    """Generate random IP address."""
    return f"{random.randint(1, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def private_ip() -> str:
    """Generate private IP address."""
    prefix = random.choice([
        f"192.168.{random.randint(0, 255)}",
        f"10.{random.randint(0, 255)}.{random.randint(0, 255)}",
        f"172.{random.randint(16, 31)}.{random.randint(0, 255)}",
    ])
    return f"{prefix}.{random.randint(1, 254)}"


def public_ip() -> str:
    """Generate public IP address."""
    # Avoid private ranges
    first_octet = random.choice([
        random.randint(1, 9),
        random.randint(11, 126),
        random.randint(128, 169),
        random.randint(171, 172),
        random.randint(173, 191),
        random.randint(193, 223),
    ])
    return f"{first_octet}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def random_timestamp(days_back: int = 7) -> str:
    """Generate random timestamp within specified days."""
    now = datetime.now()
    delta = timedelta(
        days=random.randint(0, days_back),
        hours=random.randint(0, 23),
        minutes=random.randint(0, 59),
        seconds=random.randint(0, 59),
    )
    return (now - delta).strftime("%Y-%m-%d %H:%M:%S")


def generate_firewall_row(is_attack: bool = False) -> Dict[str, Any]:
    """
    Generate a single firewall log row in CICIDS2017 format.
    
    Args:
        is_attack: Whether to simulate attack traffic
        
    Returns:
        Dict with CICIDS2017-compatible columns
    """
    # Determine if this is internal or external traffic
    is_outbound = random.random() < 0.3
    
    if is_outbound:
        src_ip = private_ip()
        dst_ip = public_ip()
    else:
        src_ip = public_ip()
        dst_ip = private_ip()
    
    # Port selection based on attack status
    if is_attack:
        dst_port = random.choice([
            22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
            1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443,
            random.randint(1024, 65535),  # Random high port
        ])
        protocol = random.choice([6, 6, 6, 17, 1])  # TCP heavy
        label = random.choice([
            "DoS Hulk", "DDoS", "PortScan", "Bot", "Infiltration",
            "Web Attack", "SSH-Patator", "FTP-Patator", "Heartbleed",
        ])
        # Attack traffic characteristics
        packet_count = random.randint(100, 10000)
        byte_count = random.randint(10000, 1000000)
        flow_duration = random.randint(1, 3600)
        flags = random.choice(["SYN", "SYN,ACK", "FIN,PSH,ACK", "RST"])
    else:
        dst_port = random.choice([80, 443, 22, 53, 123, 25, 587])
        protocol = random.choice([6, 6, 17])  # TCP/UDP
        label = "BENIGN"
        packet_count = random.randint(1, 100)
        byte_count = random.randint(64, 65535)
        flow_duration = random.randint(0, 300)
        flags = random.choice(["PSH,ACK", "ACK", "FIN,ACK"])
    
    return {
        "Flow ID": f"{src_ip}-{dst_ip}-{dst_port}-{protocol}-{random.randint(1000, 9999)}",
        "Source IP": src_ip,
        "Source Port": random.randint(1024, 65535),
        "Destination IP": dst_ip,
        "Destination Port": dst_port,
        "Protocol": protocol,
        "Timestamp": random_timestamp(),
        "Flow Duration": flow_duration,
        "Total Fwd Packets": packet_count,
        "Total Backward Packets": random.randint(1, max(1, packet_count // 2)),
        "Total Length of Fwd Packets": byte_count,
        "Total Length of Bwd Packets": random.randint(64, max(65, byte_count // 2)),
        "Fwd Packet Length Max": random.randint(64, 1500),
        "Fwd Packet Length Min": random.randint(40, 64),
        "Fwd Packet Length Mean": round(random.uniform(100, 800), 2),
        "Fwd Packet Length Std": round(random.uniform(10, 500), 2),
        "Bwd Packet Length Max": random.randint(64, 1500),
        "Bwd Packet Length Min": random.randint(40, 64),
        "Bwd Packet Length Mean": round(random.uniform(100, 800), 2),
        "Bwd Packet Length Std": round(random.uniform(10, 500), 2),
        "Flow Bytes/s": round(byte_count / max(flow_duration, 1), 2),
        "Flow Packets/s": round(packet_count / max(flow_duration, 1), 2),
        "Flow IAT Mean": round(random.uniform(0.001, 100), 6),
        "Flow IAT Std": round(random.uniform(0.001, 50), 6),
        "Flow IAT Max": round(random.uniform(0.1, 1000), 6),
        "Flow IAT Min": round(random.uniform(0, 0.1), 6),
        "Fwd IAT Total": round(random.uniform(0.1, max(0.2, flow_duration)), 6),
        "Fwd IAT Mean": round(random.uniform(0.001, 10), 6),
        "Fwd IAT Std": round(random.uniform(0.001, 5), 6),
        "Fwd IAT Max": round(random.uniform(0.1, 100), 6),
        "Fwd IAT Min": round(random.uniform(0, 0.1), 6),
        "Bwd IAT Total": round(random.uniform(0.1, max(0.2, flow_duration)), 6),
        "Bwd IAT Mean": round(random.uniform(0.001, 10), 6),
        "Bwd IAT Std": round(random.uniform(0.001, 5), 6),
        "Bwd IAT Max": round(random.uniform(0.1, 100), 6),
        "Bwd IAT Min": round(random.uniform(0, 0.1), 6),
        "Fwd PSH Flags": random.randint(0, 10),
        "Bwd PSH Flags": random.randint(0, 5),
        "Fwd URG Flags": 0,
        "Bwd URG Flags": 0,
        "Fwd Header Length": random.randint(20, 60),
        "Bwd Header Length": random.randint(20, 60),
        "Fwd Packets/s": round(random.uniform(0.1, 1000), 2),
        "Bwd Packets/s": round(random.uniform(0.1, 500), 2),
        "Min Packet Length": random.randint(40, 64),
        "Max Packet Length": random.randint(64, 1500),
        "Packet Length Mean": round(random.uniform(100, 800), 2),
        "Packet Length Std": round(random.uniform(10, 500), 2),
        "Packet Length Variance": round(random.uniform(100, 250000), 2),
        "FIN Flag Count": random.randint(0, 2),
        "SYN Flag Count": random.randint(1, 3),
        "RST Flag Count": 1 if is_attack and random.random() < 0.3 else 0,
        "PSH Flag Count": random.randint(0, 20),
        "ACK Flag Count": random.randint(1, 50),
        "URG Flag Count": 0,
        "CWE Flag Count": 0,
        "ECE Flag Count": 0,
        "Down/Up Ratio": round(random.uniform(0.1, 10), 2),
        "Average Packet Size": round(random.uniform(100, 1000), 2),
        "Avg Fwd Segment Size": round(random.uniform(50, 500), 2),
        "Avg Bwd Segment Size": round(random.uniform(50, 500), 2),
        "Fwd Header Length.1": random.randint(20, 60),
        "Fwd Avg Bytes/Bulk": 0,
        "Fwd Avg Packets/Bulk": 0,
        "Fwd Avg Bulk Rate": 0,
        "Bwd Avg Bytes/Bulk": 0,
        "Bwd Avg Packets/Bulk": 0,
        "Bwd Avg Bulk Rate": 0,
        "Subflow Fwd Packets": packet_count,
        "Subflow Fwd Bytes": byte_count,
        "Subflow Bwd Packets": random.randint(1, max(1, packet_count // 2)),
        "Subflow Bwd Bytes": random.randint(64, max(65, byte_count // 2)),
        "Init_Win_bytes_forward": random.randint(0, 65535),
        "Init_Win_bytes_backward": random.randint(0, 65535),
        "act_data_pkt_fwd": random.randint(0, packet_count),
        "min_seg_size_forward": random.randint(20, 64),
        "Active Mean": round(random.uniform(0, 100), 6),
        "Active Std": round(random.uniform(0, 50), 6),
        "Active Max": round(random.uniform(0, 1000), 6),
        "Active Min": round(random.uniform(0, 0.1), 6),
        "Idle Mean": round(random.uniform(0, 1000), 6),
        "Idle Std": round(random.uniform(0, 500), 6),
        "Idle Max": round(random.uniform(0, 10000), 6),
        "Idle Min": round(random.uniform(0, 0.1), 6),
        "Label": label,
    }


def generate_web_row(is_attack: bool = False) -> Dict[str, Any]:
    """
    Generate a single web server log row.
    
    Args:
        is_attack: Whether to simulate attack traffic
        
    Returns:
        Dict with web log columns
    """
    if is_attack:
        # Attack patterns
        attack_urls = [
            "/admin/login.php?user=admin'--",
            "/search?q=<script>alert('xss')</script>",
            "/../../../etc/passwd",
            "/api/users?id=1%20OR%201=1",
            "/wp-admin/admin-ajax.php",
            "/shell.php?cmd=whoami",
            "/cgi-bin/test.cgi",
            "/.git/config",
            "/.env",
        ]
        url = random.choice(attack_urls)
        status = random.choice([400, 401, 403, 404, 500])
        user_agent = random.choice([
            "sqlmap/1.6",
            "nikto/2.1.6",
            "ZmEu",
            "masscan/1.0",
            "Mozilla/5.0 (compatible; Nmap Scripting Engine)",
        ])
    else:
        # Normal traffic
        urls = [
            "/", "/index.html", "/about", "/contact",
            "/api/products", "/api/users/123", "/api/orders",
            "/static/main.css", "/static/app.js", "/images/logo.png",
            "/login", "/logout", "/dashboard", "/profile",
        ]
        url = random.choice(urls)
        status = random.choices([200, 201, 301, 302, 304, 400, 404, 500],
                                 weights=[0.6, 0.1, 0.05, 0.05, 0.1, 0.02, 0.05, 0.03])[0]
        if HAS_FAKER:
            user_agent = fake.user_agent()
        else:
            user_agent = random.choice([
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/15.0",
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148",
                "Mozilla/5.0 (Linux; Android 13) Chrome/120.0.6099.43",
            ])
    
    return {
        "client_ip": public_ip(),
        "timestamp": random_timestamp(),
        "method": random.choice(["GET", "GET", "GET", "POST", "PUT", "DELETE"]),
        "url": url,
        "protocol": "HTTP/1.1",
        "status_code": status,
        "bytes_sent": random.randint(100, 100000),
        "referrer": random.choice(["-", "https://google.com", "https://example.com"]),
        "user_agent": user_agent,
        "response_time_ms": random.randint(1, 5000),
    }


def generate_firewall_csv(output_path: Path, rows: int, attack_ratio: float = 0.1) -> None:
    """
    Generate firewall log CSV file.
    
    Args:
        output_path: Output file path
        rows: Number of rows to generate
        attack_ratio: Ratio of attack traffic (0.0-1.0)
    """
    print(f"Generating {rows} firewall logs ({attack_ratio*100:.0f}% attacks)...")
    
    # Generate first row to get fieldnames
    sample_row = generate_firewall_row(False)
    fieldnames = list(sample_row.keys())
    
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        
        for i in range(rows):
            is_attack = random.random() < attack_ratio
            row = generate_firewall_row(is_attack)
            writer.writerow(row)
            
            if (i + 1) % 1000 == 0:
                print(f"  Generated {i + 1}/{rows} rows...")
    
    print(f"  Saved to: {output_path}")


def generate_web_csv(output_path: Path, rows: int, attack_ratio: float = 0.1) -> None:
    """
    Generate web server log CSV file.
    
    Args:
        output_path: Output file path
        rows: Number of rows to generate
        attack_ratio: Ratio of attack traffic (0.0-1.0)
    """
    print(f"Generating {rows} web logs ({attack_ratio*100:.0f}% attacks)...")
    
    sample_row = generate_web_row(False)
    fieldnames = list(sample_row.keys())
    
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        
        for i in range(rows):
            is_attack = random.random() < attack_ratio
            row = generate_web_row(is_attack)
            writer.writerow(row)
            
            if (i + 1) % 1000 == 0:
                print(f"  Generated {i + 1}/{rows} rows...")
    
    print(f"  Saved to: {output_path}")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Generate sample security log CSV files",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Generate default sample files (50 rows each)
  python generate_sample_data.py
  
  # Generate larger datasets
  python generate_sample_data.py --rows 10000
  
  # Generate to custom directory
  python generate_sample_data.py --output /path/to/output/
  
  # Higher attack ratio for testing
  python generate_sample_data.py --attack-ratio 0.3
"""
    )
    
    parser.add_argument(
        "--rows", "-r",
        type=int,
        default=50,
        help="Number of rows per file (default: 50)"
    )
    parser.add_argument(
        "--output", "-o",
        type=Path,
        default=Path(__file__).parent.parent / "data",
        help="Output directory (default: ../data/)"
    )
    parser.add_argument(
        "--attack-ratio", "-a",
        type=float,
        default=0.1,
        help="Ratio of attack traffic (default: 0.1)"
    )
    parser.add_argument(
        "--seed", "-s",
        type=int,
        default=None,
        help="Random seed for reproducibility"
    )
    
    args = parser.parse_args()
    
    if args.seed is not None:
        random.seed(args.seed)
        print(f"Using random seed: {args.seed}")
    
    # Create output directory
    args.output.mkdir(parents=True, exist_ok=True)
    
    # Generate files
    print("=" * 50)
    print("Sample Data Generator for IDS Ingestion Testing")
    print("=" * 50)
    
    generate_firewall_csv(
        args.output / "sample_firewall.csv",
        args.rows,
        args.attack_ratio
    )
    
    generate_web_csv(
        args.output / "sample_web.csv",
        args.rows,
        args.attack_ratio
    )
    
    print("=" * 50)
    print("Generation complete!")
    print(f"\nGenerated files in: {args.output.resolve()}")
    print("\nTo test ingestion, run:")
    print(f"  python scripts/log_replayer.py --file {args.output / 'sample_firewall.csv'} --type firewall")


if __name__ == "__main__":
    main()
