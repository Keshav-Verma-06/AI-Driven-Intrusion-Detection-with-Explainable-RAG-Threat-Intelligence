#!/usr/bin/env python3
"""
Attack Traffic Simulator for Module 2 Feature Engineering Testing.

This script generates synthetic attack traffic patterns to verify that the
feature engineering pipeline correctly identifies anomalous behavior.

Attack Patterns Simulated:
1. PORT SCAN - Single IP hitting many different ports rapidly
   - Expected: High port_entropy, high conn_rate
   
2. DDoS FLOOD - Many IPs sending massive bytes to one target
   - Expected: High byte_rate, high conn_rate
   
3. BRUTE FORCE - Single IP with many failed login attempts
   - Expected: High error_ratio, elevated conn_rate

4. DATA EXFILTRATION - Large byte transfers with unusual patterns
   - Expected: High byte_rate, abnormal avg_packet_size

Why This Simulation:
- Real attack traffic is sparse in short test windows
- Allows verification of feature calculation correctness
- Enables threshold tuning for anomaly detection
- Provides ground truth labels for model validation

Usage:
    python simulate_attack_traffic.py --attack-type=portscan --duration=60
    python simulate_attack_traffic.py --all --duration=120
"""

import argparse
import asyncio
import json
import logging
import random
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

import httpx

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s"
)
logger = logging.getLogger("attack_simulator")


# Default API endpoint
DEFAULT_API_URL = "http://localhost:8000"


def generate_ip() -> str:
    """Generate a random private IP address."""
    return f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}"


def generate_public_ip() -> str:
    """Generate a random public-like IP address."""
    return f"{random.randint(1, 223)}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"


def generate_timestamp() -> str:
    """Generate current timestamp in ISO8601 format."""
    return datetime.now(timezone.utc).isoformat()


async def send_log(
    client: httpx.AsyncClient,
    endpoint: str,
    payload: Dict[str, Any],
    log_type: str = "firewall"
) -> bool:
    """
    Send a log entry to the FastAPI ingestion endpoint.
    
    Args:
        client: HTTP client
        endpoint: API base URL
        payload: Log data
        log_type: Type of log (firewall, web, flow)
        
    Returns:
        True if successful
    """
    try:
        url = f"{endpoint}/ingest/{log_type}"
        response = await client.post(url, json=payload, timeout=5.0)
        return response.status_code in (200, 201, 202)
    except Exception as e:
        logger.debug(f"Failed to send log: {e}")
        return False


async def simulate_port_scan(
    client: httpx.AsyncClient,
    endpoint: str,
    attacker_ip: str,
    target_ip: str,
    port_count: int = 100,
    delay_ms: float = 10
) -> Dict[str, Any]:
    """
    Simulate a port scan attack.
    
    A port scan rapidly probes many ports to discover open services.
    This should result in HIGH port_entropy and HIGH conn_rate.
    
    Args:
        client: HTTP client
        endpoint: API endpoint
        attacker_ip: Source IP of attacker
        target_ip: Target IP being scanned
        port_count: Number of ports to scan
        delay_ms: Delay between probes (milliseconds)
        
    Returns:
        Statistics dictionary
    """
    logger.info(f"[PORT SCAN] Starting: {attacker_ip} -> {target_ip} ({port_count} ports)")
    
    stats = {"sent": 0, "success": 0, "attack_type": "PORT_SCAN"}
    ports = list(range(1, port_count + 1))  # Scan ports 1-100
    random.shuffle(ports)
    
    for port in ports:
        payload = {
            "source_ip": attacker_ip,
            "dest_ip": target_ip,
            "dst_port": port,
            "protocol": "TCP",
            "bytes": random.randint(40, 100),  # Small SYN packets
            "packet_count": 1,
            "action": "deny",  # Most ports closed
            "timestamp": generate_timestamp()
        }
        
        success = await send_log(client, endpoint, payload, "firewall")
        stats["sent"] += 1
        if success:
            stats["success"] += 1
        
        await asyncio.sleep(delay_ms / 1000)
    
    logger.info(f"[PORT SCAN] Complete: {stats['success']}/{stats['sent']} sent successfully")
    return stats


async def simulate_ddos_flood(
    client: httpx.AsyncClient,
    endpoint: str,
    target_ip: str,
    attacker_count: int = 50,
    packets_per_attacker: int = 20,
    delay_ms: float = 5
) -> Dict[str, Any]:
    """
    Simulate a DDoS flood attack.
    
    Multiple attackers send massive traffic to a single target.
    This should result in HIGH byte_rate and HIGH conn_rate.
    
    Args:
        client: HTTP client
        endpoint: API endpoint
        target_ip: Target IP being flooded
        attacker_count: Number of attacking IPs
        packets_per_attacker: Packets each attacker sends
        delay_ms: Delay between packets
        
    Returns:
        Statistics dictionary
    """
    logger.info(f"[DDoS FLOOD] Starting: {attacker_count} attackers -> {target_ip}")
    
    stats = {"sent": 0, "success": 0, "attack_type": "DDOS_FLOOD"}
    attacker_ips = [generate_ip() for _ in range(attacker_count)]
    
    for _ in range(packets_per_attacker):
        for attacker_ip in attacker_ips:
            payload = {
                "source_ip": attacker_ip,
                "dest_ip": target_ip,
                "dst_port": 80,  # Common target port
                "protocol": "UDP",  # Common for amplification
                "bytes": random.randint(50000, 150000),  # Large packets
                "packet_count": random.randint(100, 500),
                "action": "allow",  # Packets are getting through
                "timestamp": generate_timestamp()
            }
            
            success = await send_log(client, endpoint, payload, "firewall")
            stats["sent"] += 1
            if success:
                stats["success"] += 1
            
            await asyncio.sleep(delay_ms / 1000)
    
    logger.info(f"[DDoS FLOOD] Complete: {stats['success']}/{stats['sent']} sent successfully")
    return stats


async def simulate_brute_force(
    client: httpx.AsyncClient,
    endpoint: str,
    attacker_ip: str,
    target_ip: str,
    attempt_count: int = 100,
    delay_ms: float = 20
) -> Dict[str, Any]:
    """
    Simulate a brute force login attack.
    
    Single IP making many failed authentication attempts.
    This should result in HIGH error_ratio.
    
    Args:
        client: HTTP client
        endpoint: API endpoint
        attacker_ip: Attacking IP
        target_ip: Target server IP
        attempt_count: Number of login attempts
        delay_ms: Delay between attempts
        
    Returns:
        Statistics dictionary
    """
    logger.info(f"[BRUTE FORCE] Starting: {attacker_ip} -> {target_ip} ({attempt_count} attempts)")
    
    stats = {"sent": 0, "success": 0, "attack_type": "BRUTE_FORCE"}
    
    for i in range(attempt_count):
        # 95% of attempts fail (realistic brute force)
        is_success = random.random() > 0.95
        status_code = 200 if is_success else random.choice([401, 403])
        
        payload = {
            "source_ip": attacker_ip,
            "url": f"/login?attempt={i}",
            "method": "POST",
            "status_code": status_code,
            "response_size": random.randint(200, 500),
            "user_agent": "Mozilla/5.0 BruteForcer/1.0",
            "timestamp": generate_timestamp()
        }
        
        success = await send_log(client, endpoint, payload, "web")
        stats["sent"] += 1
        if success:
            stats["success"] += 1
        
        await asyncio.sleep(delay_ms / 1000)
    
    logger.info(f"[BRUTE FORCE] Complete: {stats['success']}/{stats['sent']} sent successfully")
    return stats


async def simulate_data_exfiltration(
    client: httpx.AsyncClient,
    endpoint: str,
    internal_ip: str,
    external_ip: str,
    transfer_count: int = 50,
    delay_ms: float = 100
) -> Dict[str, Any]:
    """
    Simulate data exfiltration.
    
    Large outbound data transfers to external IP.
    This should result in HIGH byte_rate with unusual pattern.
    
    Args:
        client: HTTP client
        endpoint: API endpoint
        internal_ip: Compromised internal host
        external_ip: External C2 server
        transfer_count: Number of transfers
        delay_ms: Delay between transfers
        
    Returns:
        Statistics dictionary
    """
    logger.info(f"[DATA EXFIL] Starting: {internal_ip} -> {external_ip}")
    
    stats = {"sent": 0, "success": 0, "attack_type": "DATA_EXFILTRATION"}
    
    for i in range(transfer_count):
        payload = {
            "source_ip": internal_ip,
            "dest_ip": external_ip,
            "dst_port": 443,  # Common exfil port
            "protocol": "TCP",
            "bytes": random.randint(500000, 5000000),  # Large transfers
            "packet_count": random.randint(1000, 5000),
            "action": "allow",
            "timestamp": generate_timestamp()
        }
        
        success = await send_log(client, endpoint, payload, "firewall")
        stats["sent"] += 1
        if success:
            stats["success"] += 1
        
        await asyncio.sleep(delay_ms / 1000)
    
    logger.info(f"[DATA EXFIL] Complete: {stats['success']}/{stats['sent']} sent successfully")
    return stats


async def simulate_benign_traffic(
    client: httpx.AsyncClient,
    endpoint: str,
    duration_sec: int = 30,
    rate_per_sec: float = 10
) -> Dict[str, Any]:
    """
    Simulate normal benign traffic for baseline.
    
    This provides contrast to attack traffic and helps establish
    normal behavior patterns.
    
    Args:
        client: HTTP client
        endpoint: API endpoint
        duration_sec: Duration of simulation
        rate_per_sec: Logs per second
        
    Returns:
        Statistics dictionary
    """
    logger.info(f"[BENIGN] Starting: {duration_sec}s at {rate_per_sec}/sec")
    
    stats = {"sent": 0, "success": 0, "attack_type": "BENIGN"}
    internal_ips = [generate_ip() for _ in range(20)]
    common_ports = [80, 443, 22, 53, 25, 110, 143, 3306, 5432, 6379]
    
    start_time = time.time()
    while time.time() - start_time < duration_sec:
        src_ip = random.choice(internal_ips)
        dst_ip = generate_public_ip()
        
        payload = {
            "source_ip": src_ip,
            "dest_ip": dst_ip,
            "dst_port": random.choice(common_ports),
            "protocol": random.choice(["TCP", "UDP"]),
            "bytes": random.randint(100, 10000),
            "packet_count": random.randint(1, 50),
            "action": "allow",
            "timestamp": generate_timestamp()
        }
        
        success = await send_log(client, endpoint, payload, "firewall")
        stats["sent"] += 1
        if success:
            stats["success"] += 1
        
        await asyncio.sleep(1 / rate_per_sec)
    
    logger.info(f"[BENIGN] Complete: {stats['success']}/{stats['sent']} sent successfully")
    return stats


async def run_all_simulations(
    endpoint: str,
    duration_sec: int = 60
) -> List[Dict[str, Any]]:
    """
    Run all attack simulations sequentially with interspersed benign traffic.
    
    Args:
        endpoint: API endpoint
        duration_sec: Total duration for simulations
        
    Returns:
        List of statistics for each simulation
    """
    all_stats = []
    
    async with httpx.AsyncClient() as client:
        # 1. Start with benign baseline
        logger.info("\n" + "="*60)
        logger.info("PHASE 1: Establishing benign baseline")
        logger.info("="*60)
        stats = await simulate_benign_traffic(client, endpoint, duration_sec=15, rate_per_sec=20)
        all_stats.append(stats)
        
        # 2. Port Scan Attack
        logger.info("\n" + "="*60)
        logger.info("PHASE 2: Port Scan Attack")
        logger.info("="*60)
        attacker_ip = "10.0.0.66"  # Fixed IP for easy verification
        target_ip = "192.168.1.100"
        stats = await simulate_port_scan(client, endpoint, attacker_ip, target_ip, port_count=100)
        all_stats.append(stats)
        
        # 3. Brief benign traffic
        await asyncio.sleep(2)
        
        # 4. DDoS Attack
        logger.info("\n" + "="*60)
        logger.info("PHASE 3: DDoS Flood Attack")
        logger.info("="*60)
        stats = await simulate_ddos_flood(client, endpoint, "192.168.1.1", attacker_count=30, packets_per_attacker=10)
        all_stats.append(stats)
        
        # 5. Brief benign traffic
        await asyncio.sleep(2)
        
        # 6. Brute Force Attack
        logger.info("\n" + "="*60)
        logger.info("PHASE 4: Brute Force Attack")
        logger.info("="*60)
        stats = await simulate_brute_force(client, endpoint, "10.0.0.99", "192.168.1.5", attempt_count=50)
        all_stats.append(stats)
        
        # 7. Data Exfiltration
        logger.info("\n" + "="*60)
        logger.info("PHASE 5: Data Exfiltration")
        logger.info("="*60)
        stats = await simulate_data_exfiltration(client, endpoint, "192.168.1.50", "203.0.113.99", transfer_count=30)
        all_stats.append(stats)
        
        # 8. Final benign traffic
        logger.info("\n" + "="*60)
        logger.info("PHASE 6: Final benign traffic")
        logger.info("="*60)
        stats = await simulate_benign_traffic(client, endpoint, duration_sec=10, rate_per_sec=15)
        all_stats.append(stats)
    
    return all_stats


def print_summary(all_stats: List[Dict[str, Any]]) -> None:
    """Print a summary of all simulations."""
    print("\n" + "="*60)
    print("ATTACK SIMULATION SUMMARY")
    print("="*60)
    
    total_sent = 0
    total_success = 0
    
    for stats in all_stats:
        attack_type = stats.get("attack_type", "UNKNOWN")
        sent = stats.get("sent", 0)
        success = stats.get("success", 0)
        total_sent += sent
        total_success += success
        
        success_rate = (success / sent * 100) if sent > 0 else 0
        print(f"  {attack_type:20s}: {success:4d}/{sent:4d} ({success_rate:.0f}%)")
    
    print("-"*60)
    overall_rate = (total_success / total_sent * 100) if total_sent > 0 else 0
    print(f"  {'TOTAL':20s}: {total_success:4d}/{total_sent:4d} ({overall_rate:.0f}%)")
    print("="*60)
    
    print("\nExpected Feature Observations:")
    print("  - PORT SCAN IP (10.0.0.66): HIGH port_entropy (>6.0)")
    print("  - DDoS ATTACKERS: HIGH byte_rate, conn_rate")
    print("  - BRUTE FORCE IP (10.0.0.99): HIGH error_ratio (>0.9)")
    print("  - EXFIL IP (192.168.1.50): HIGH byte_rate, avg_packet_size")
    print("\nRun the preprocessor to analyze: python app/preprocessor.py")


async def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description="Attack Traffic Simulator")
    parser.add_argument("--api-url", default=DEFAULT_API_URL,
                       help="FastAPI ingestion endpoint")
    parser.add_argument("--attack-type", choices=["portscan", "ddos", "bruteforce", "exfil", "all"],
                       default="all", help="Type of attack to simulate")
    parser.add_argument("--duration", type=int, default=60,
                       help="Duration of simulation in seconds")
    parser.add_argument("--attacker-ip", default=None,
                       help="Attacker IP (auto-generated if not specified)")
    parser.add_argument("--target-ip", default=None,
                       help="Target IP (auto-generated if not specified)")
    args = parser.parse_args()
    
    logger.info(f"Attack Simulator starting...")
    logger.info(f"  API URL: {args.api_url}")
    logger.info(f"  Attack Type: {args.attack_type}")
    
    # Verify API is reachable
    async with httpx.AsyncClient() as client:
        try:
            response = await client.get(f"{args.api_url}/health", timeout=5.0)
            if response.status_code != 200:
                logger.warning(f"API health check returned: {response.status_code}")
        except Exception as e:
            logger.error(f"Cannot reach API at {args.api_url}: {e}")
            logger.error("Make sure the ingestion service is running: docker-compose up -d app")
            sys.exit(1)
    
    start_time = time.time()
    
    if args.attack_type == "all":
        all_stats = await run_all_simulations(args.api_url, args.duration)
    else:
        all_stats = []
        attacker_ip = args.attacker_ip or generate_ip()
        target_ip = args.target_ip or generate_ip()
        
        async with httpx.AsyncClient() as client:
            if args.attack_type == "portscan":
                stats = await simulate_port_scan(client, args.api_url, attacker_ip, target_ip)
            elif args.attack_type == "ddos":
                stats = await simulate_ddos_flood(client, args.api_url, target_ip)
            elif args.attack_type == "bruteforce":
                stats = await simulate_brute_force(client, args.api_url, attacker_ip, target_ip)
            elif args.attack_type == "exfil":
                stats = await simulate_data_exfiltration(client, args.api_url, attacker_ip, target_ip)
            all_stats.append(stats)
    
    duration = time.time() - start_time
    print_summary(all_stats)
    
    logger.info(f"\nSimulation completed in {duration:.1f} seconds")


if __name__ == "__main__":
    asyncio.run(main())
