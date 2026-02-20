#!/usr/bin/env python3
import argparse
import ipaddress
import subprocess
import socket
import csv
import sys
import time
import concurrent.futures
import platform
import re
from datetime import datetime

# ANSI Color codes for a visually appealing response
class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

def get_mac_address(ip_address):
    """
    Attempts to find the MAC address for a given IP address on the local network.
    Uses the arp cache on Linux.
    """
    try:
        # On Linux, we can check /proc/net/arp or run the 'arp' command
        # Reading /proc/net/arp is faster and doesn't require extra processes
        with open('/proc/net/arp', 'r') as f:
            lines = f.readlines()
            for line in lines[1:]:  # Skip header
                parts = line.split()
                if len(parts) >= 4 and parts[0] == str(ip_address):
                    return parts[3]
    except Exception:
        pass
    return "Unknown"

def get_hostname(ip_address):
    """
    Performs a reverse DNS lookup to get the hostname.
    """
    try:
        hostname, _, _ = socket.gethostbyaddr(str(ip_address))
        return hostname
    except (socket.herror, socket.gaierror):
        return "Unknown"

def ping_host(ip):
    """
    Pings a host and returns its status, response time, and any error message.
    """
    ip_str = str(ip)
    
    # Determine the ping command parameters based on OS
    if platform.system().lower() == "windows":
        cmd = ["ping", "-n", "1", "-w", "1000", ip_str]
    else:
        # -c 1: one packet, -W 1: wait 1 second for response
        cmd = ["ping", "-c", "1", "-W", "1", ip_str]
    
    start_time = time.time()
    try:
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        end_time = time.time()
        
        duration = round((end_time - start_time) * 1000, 2)
        
        if result.returncode == 0:
            # Try to extract the actual time from ping output for more accuracy if needed
            # but duration is a good fallback.
            # On Linux: "64 bytes from ...: icmp_seq=1 ttl=64 time=0.045 ms"
            match = re.search(r'time=([\d.]+)\s*ms', result.stdout)
            if match:
                duration = float(match.group(1))
            
            return {
                "ip": ip_str,
                "status": "UP",
                "latency": f"{duration}ms",
                "error": None,
                "hostname": get_hostname(ip),
                "mac": get_mac_address(ip)
            }
        else:
            return {
                "ip": ip_str,
                "status": "DOWN",
                "latency": "No response",
                "error": None,
                "hostname": "Unknown",
                "mac": "Unknown"
            }
    except Exception as e:
        return {
            "ip": ip_str,
            "status": "ERROR",
            "latency": "N/A",
            "error": str(e),
            "hostname": "Unknown",
            "mac": "Unknown"
        }

def scan_network(network_cidr, output_csv=None, max_threads=50):
    try:
        network = ipaddress.ip_network(network_cidr, strict=False)
        hosts = list(network.hosts())
        
        if not hosts:
            # Case for /32 or similar where it's just one IP
            hosts = [network.network_address]

        print(f"\n{Colors.BOLD}Scanning network {network_cidr}...{Colors.ENDC}")
        print(f"Total valid hosts to scan: {len(hosts)}\n")

        results = []
        up_count = 0
        down_count = 0
        error_count = 0

        # Use ThreadPoolExecutor for faster scanning
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
            future_to_ip = {executor.submit(ping_host, ip): ip for ip in hosts}
            
            for future in concurrent.futures.as_completed(future_to_ip):
                res = future.result()
                results.append(res)
                
                # Format output
                if res["status"] == "UP":
                    status_str = f"{Colors.OKGREEN}UP{Colors.ENDC}"
                    up_count += 1
                    latency_str = f"({res['latency']})"
                    print(f"{res['ip']:<15} - {status_str:<13} {latency_str}")
                    if res["hostname"] != "Unknown":
                        print(f"  {Colors.OKCYAN}Hostname:{Colors.ENDC} {res['hostname']}")
                    if res["mac"] != "Unknown" and res["mac"] != "00:00:00:00:00:00":
                        print(f"  {Colors.OKBLUE}MAC:{Colors.ENDC}      {res['mac']}")
                elif res["status"] == "DOWN":
                    status_str = f"{Colors.FAIL}DOWN{Colors.ENDC}"
                    down_count += 1
                    print(f"{res['ip']:<15} - {status_str:<13} ({res['latency']})")
                else:
                    status_str = f"{Colors.WARNING}ERROR{Colors.ENDC}"
                    error_count += 1
                    print(f"{res['ip']:<15} - {status_str:<13} ({res['error']})")

        print(f"\n{Colors.BOLD}Scan complete.{Colors.ENDC} Found {Colors.OKGREEN}{up_count} active hosts{Colors.ENDC}, {Colors.FAIL}{down_count} down{Colors.ENDC}, {Colors.WARNING}{error_count} error{Colors.ENDC}")

        # Sort results by IP address for CSV export
        results.sort(key=lambda x: ipaddress.ip_address(x["ip"]))

        if output_csv:
            try:
                with open(output_csv, mode='w', newline='') as f:
                    writer = csv.DictWriter(f, fieldnames=["ip", "status", "latency", "hostname", "mac", "error"])
                    writer.writeheader()
                    writer.writerows(results)
                print(f"{Colors.OKCYAN}Results exported to {output_csv}{Colors.ENDC}")
            except Exception as e:
                print(f"{Colors.FAIL}Error exporting to CSV: {e}{Colors.ENDC}")

    except ValueError as e:
        print(f"{Colors.FAIL}Error: Invalid CIDR notation '{network_cidr}'. {e}{Colors.ENDC}")
        sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n{Colors.WARNING}Scan interrupted by user.{Colors.ENDC}")
        sys.exit(0)

def main():
    parser = argparse.ArgumentParser(description="IP Freely - A simple network scanner")
    parser.add_argument("range", help="CIDR notation of the network range to scan (e.g., 192.168.1.0/24)")
    parser.add_argument("--csv", help="Optional: Path to save results as a CSV file", default=None)
    parser.add_argument("--threads", type=int, help="Optional: Maximum number of concurrent threads (default: 50)", default=50)
    
    args = parser.parse_args()
    
    scan_network(args.range, args.csv, args.threads)

if __name__ == "__main__":
    main()
