#!/usr/bin/env python3
import socket
import sys
import argparse
import json
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Dict, Tuple
import time

# Common port to service mapping
COMMON_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP",
    110: "POP3", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
    143: "IMAP", 161: "SNMP", 162: "SNMP", 179: "BGP", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 515: "LPD",
    587: "SMTP", 631: "IPP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 9090: "HTTP-Alt", 27017: "MongoDB", 11211: "Memcached"
}

# Top 100 most common ports for quick scan
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5900, 8080, 8443, 20, 69, 123, 137, 138, 161, 162,
    389, 636, 1433, 1521, 3268, 5432, 5060, 5061, 6379, 8000, 8008, 8888,
    9090, 9999, 10000, 27017, 50000, 50070, 5672, 15672, 11211, 6667, 6660,
    6661, 6662, 6663, 6664, 6665, 6666, 6668, 6669, 194, 6697, 994, 7001,
    5000, 5001, 5555, 554, 1080, 1194, 1337, 1900, 2049, 2082, 2083, 2086,
    2087, 2095, 2096, 2181, 4444, 4567, 4711, 4712, 5431, 5800, 5801, 6000,
    7000, 7002, 8009, 8081, 8082, 8089, 8180, 8181, 9000, 9001, 9080, 9200
]

# ANSI color codes
class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    RESET = '\033[0m'
    BOLD = '\033[1m'


class PortScanner:
    def __init__(self, hostname: str, timeout: float = 1.0, threads: int = 100):
        self.hostname = hostname
        self.timeout = timeout
        self.threads = threads
        self.results = []

    def scan_port(self, port: int, banner_grab: bool = False) -> Tuple[int, bool, str, str]:
        """
        Scan a single port on the target host.
        Returns: (port, is_open, service_name, banner)
        """
        service = COMMON_PORTS.get(port, "Unknown")
        banner = ""

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                result = sock.connect_ex((self.hostname, port))

                if result == 0:
                    # Port is open
                    if banner_grab:
                        banner = self._grab_banner(sock)
                    return (port, True, service, banner)
                else:
                    return (port, False, service, banner)
        except socket.gaierror:
            raise Exception(f"Hostname {self.hostname} could not be resolved")
        except socket.error:
            return (port, False, service, banner)
        except Exception:
            return (port, False, service, banner)

    def _grab_banner(self, sock: socket.socket) -> str:
        """Attempt to grab service banner"""
        try:
            sock.send(b'HEAD / HTTP/1.0\r\n\r\n')
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            return banner[:200]  # Limit banner length
        except:
            return ""

    def scan_ports(self, ports: List[int], banner_grab: bool = False, verbose: bool = True) -> List[Dict]:
        """
        Scan multiple ports using thread pool.
        Returns list of open ports with details.
        """
        open_ports = []
        total_ports = len(ports)
        scanned = 0

        if verbose:
            print(f"\n{Colors.CYAN}[*] Starting scan on {self.hostname}{Colors.RESET}")
            print(f"{Colors.CYAN}[*] Scanning {total_ports} ports with {self.threads} threads{Colors.RESET}")
            print(f"{Colors.CYAN}[*] Timeout: {self.timeout}s{Colors.RESET}\n")
            start_time = time.time()

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_port = {
                executor.submit(self.scan_port, port, banner_grab): port
                for port in ports
            }

            for future in as_completed(future_to_port):
                scanned += 1
                port, is_open, service, banner = future.result()

                if is_open:
                    port_info = {
                        'port': port,
                        'service': service,
                        'banner': banner
                    }
                    open_ports.append(port_info)

                    if verbose:
                        banner_text = f" - {banner[:50]}" if banner else ""
                        print(f"{Colors.GREEN}[+] Port {port:5d} OPEN    {service:15s}{banner_text}{Colors.RESET}")

                # Progress indicator
                if verbose and scanned % 100 == 0:
                    progress = (scanned / total_ports) * 100
                    elapsed = time.time() - start_time
                    rate = scanned / elapsed if elapsed > 0 else 0
                    print(f"{Colors.YELLOW}[*] Progress: {scanned}/{total_ports} ({progress:.1f}%) - {rate:.0f} ports/sec{Colors.RESET}")

        if verbose:
            elapsed = time.time() - start_time
            print(f"\n{Colors.CYAN}[*] Scan completed in {elapsed:.2f} seconds{Colors.RESET}")
            print(f"{Colors.BOLD}{Colors.GREEN}[*] Found {len(open_ports)} open port(s){Colors.RESET}\n")

        self.results = open_ports
        return open_ports


def parse_port_range(port_range_str: str) -> List[int]:
    """
    Parse port range string like '80,443,8000-8100' into list of ports.
    """
    ports = []
    parts = port_range_str.split(',')

    for part in parts:
        part = part.strip()
        if '-' in part:
            # Range like 8000-8100
            start, end = part.split('-')
            try:
                start_port = int(start)
                end_port = int(end)
                if start_port < 1 or end_port > 65535 or start_port > end_port:
                    raise ValueError(f"Invalid port range: {part}")
                ports.extend(range(start_port, end_port + 1))
            except ValueError as e:
                raise ValueError(f"Invalid port range: {part}")
        else:
            # Single port
            try:
                port = int(part)
                if port < 1 or port > 65535:
                    raise ValueError(f"Port must be between 1-65535: {port}")
                ports.append(port)
            except ValueError:
                raise ValueError(f"Invalid port: {part}")

    return sorted(list(set(ports)))  # Remove duplicates and sort


def save_json(results: List[Dict], filename: str, hostname: str):
    """Save results to JSON file"""
    output = {
        'scan_time': datetime.now().isoformat(),
        'target': hostname,
        'open_ports': results
    }
    with open(filename, 'w') as f:
        json.dump(output, f, indent=2)
    print(f"{Colors.GREEN}[+] Results saved to {filename}{Colors.RESET}")


def save_csv(results: List[Dict], filename: str):
    """Save results to CSV file"""
    with open(filename, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['port', 'service', 'banner'])
        writer.writeheader()
        writer.writerows(results)
    print(f"{Colors.GREEN}[+] Results saved to {filename}{Colors.RESET}")


def main():
    parser = argparse.ArgumentParser(
        description='Fast multi-threaded port scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s 192.168.1.1                          # Quick scan (top 100 ports)
  %(prog)s example.com --full                   # Scan all 65535 ports
  %(prog)s 10.0.0.1 -p 80,443,8000-8100        # Scan specific ports
  %(prog)s localhost --threads 200 --timeout 0.5  # Fast scan with custom settings
  %(prog)s 192.168.1.1 --banner --json results.json  # Scan with banner grab and save to JSON
        """
    )

    parser.add_argument('host', help='Target hostname or IP address')
    parser.add_argument('-p', '--ports', type=str,
                       help='Port range (e.g., "80,443,8000-8100")')
    parser.add_argument('--quick', action='store_true',
                       help='Quick scan (top 100 common ports) - default')
    parser.add_argument('--full', action='store_true',
                       help='Full scan (all 65535 ports)')
    parser.add_argument('-t', '--threads', type=int, default=100,
                       help='Number of threads (default: 100)')
    parser.add_argument('--timeout', type=float, default=1.0,
                       help='Socket timeout in seconds (default: 1.0)')
    parser.add_argument('--banner', action='store_true',
                       help='Attempt to grab service banners')
    parser.add_argument('--json', type=str, metavar='FILE',
                       help='Save results to JSON file')
    parser.add_argument('--csv', type=str, metavar='FILE',
                       help='Save results to CSV file')
    parser.add_argument('-q', '--quiet', action='store_true',
                       help='Quiet mode (minimal output)')

    args = parser.parse_args()

    # Determine which ports to scan
    if args.ports:
        try:
            ports = parse_port_range(args.ports)
        except ValueError as e:
            print(f"{Colors.RED}[!] Error: {e}{Colors.RESET}")
            sys.exit(1)
    elif args.full:
        ports = list(range(1, 65536))
    else:
        # Default to quick scan
        ports = TOP_PORTS

    # Validate arguments
    if args.threads < 1 or args.threads > 1000:
        print(f"{Colors.RED}[!] Error: Thread count must be between 1-1000{Colors.RESET}")
        sys.exit(1)

    if args.timeout <= 0 or args.timeout > 30:
        print(f"{Colors.RED}[!] Error: Timeout must be between 0-30 seconds{Colors.RESET}")
        sys.exit(1)

    # Banner
    if not args.quiet:
        print(f"{Colors.BOLD}{Colors.MAGENTA}")
        print("=" * 60)
        print("  PORT SCANNER")
        print("=" * 60)
        print(f"{Colors.RESET}")

    # Run scan
    try:
        scanner = PortScanner(args.host, timeout=args.timeout, threads=args.threads)
        results = scanner.scan_ports(ports, banner_grab=args.banner, verbose=not args.quiet)

        # Display results summary
        if not args.quiet and results:
            print(f"{Colors.BOLD}Open Ports Summary:{Colors.RESET}")
            print(f"{Colors.BOLD}{'PORT':<10} {'SERVICE':<20} {'BANNER'}{Colors.RESET}")
            print("-" * 80)
            for port_info in results:
                banner = port_info['banner'][:50] if port_info['banner'] else '-'
                print(f"{port_info['port']:<10} {port_info['service']:<20} {banner}")

        # Save results
        if args.json:
            save_json(results, args.json, args.host)

        if args.csv:
            save_csv(results, args.csv)

    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}[!] Scan interrupted by user{Colors.RESET}")
        sys.exit(0)
    except Exception as e:
        print(f"{Colors.RED}[!] Error: {e}{Colors.RESET}")
        sys.exit(1)


if __name__ == "__main__":
    main()
