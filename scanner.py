#!/usr/bin/env python3
"""
Basic LAN scanner:
 - ARP sweep to discover active hosts (IP, MAC)
 - Threaded TCP port scan per host (configurable port ranges)
 - Optional save to JSON
Run as root: sudo python3 scanner.py -n 192.168.1.0/24
"""

import argparse
import socket
import concurrent.futures
import json
import time
from scapy.all import ARP, Ether, srp

# ----------------------
# Network discovery (ARP)
# ----------------------
def scan_network(network_cidr, timeout=2):
    """
    ARP scan the given network (e.g. 192.168.1.0/24).
    Returns list of dicts: {'ip':..., 'mac':...}
    """
    print(f"[+] ARP scanning {network_cidr} (timeout={timeout}s) ... (run as root)")
    arp = ARP(pdst=network_cidr)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    answered = srp(ether/arp, timeout=timeout, verbose=False)[0]

    devices = []
    for sent, received in answered:
        devices.append({'ip': received.psrc, 'mac': received.hwsrc})
    return devices

# ----------------
# Port parsing util
# ----------------
def parse_ports(ports_str):
    """
    Accepts strings like "22,80,443,1000-1024" or "1-1024"
    Returns sorted list of unique ports (ints).
    """
    ports = set()
    for part in ports_str.split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            a, b = part.split('-', 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)

# -------------
# Single-port check
# -------------
def check_port(ip, port, timeout=0.5):
    """
    Return port if open, else None.
    Uses TCP connect (connect_ex).
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        res = s.connect_ex((ip, port))
        s.close()
        if res == 0:
            return port
    except Exception:
        pass
    return None

# -------------------------
# Threaded port scanner
# -------------------------
def scan_ports_for_host(ip, ports, threads=100, timeout=0.5):
    """
    Scans ports (iterable of ints) on given ip using threads.
    Returns sorted list of open ports.
    """
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as exe:
        future_to_port = {exe.submit(check_port, ip, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(future_to_port):
            try:
                result = fut.result()
                if result:
                    open_ports.append(result)
            except Exception:
                pass
    return sorted(open_ports)

# -------------------------
# Main CLI & orchestration
# -------------------------
def main():
    parser = argparse.ArgumentParser(description="Basic LAN ARP + Port Scanner")
    parser.add_argument("-n", "--network", required=True,
                        help="Target network in CIDR (e.g. 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="Ports to scan. Examples: '22,80,443' or '1-1024' (default 1-1024)")
    parser.add_argument("-t", "--threads", type=int, default=100,
                        help="Max threads for port scanning (default 100)")
    parser.add_argument("--timeout", type=float, default=0.5,
                        help="Socket timeout in seconds for port connect (default 0.5)")
    parser.add_argument("-s", "--save", help="Save results to JSON file (optional)")
    args = parser.parse_args()

    start = time.time()
    devices = scan_network(args.network)
    if not devices:
        print("[!] No active devices found (check network CIDR or permissions). Exiting.")
        return

    ports = parse_ports(args.ports)
    print(f"[+] {len(devices)} device(s) found. Scanning {len(ports)} ports per host (threads={args.threads})...\n")

    # Scan ports for each device
    for dev in devices:
        ip = dev['ip']
        print(f"---\nScanning {ip} ...")
        open_ports = scan_ports_for_host(ip, ports, threads=args.threads, timeout=args.timeout)
        dev['open_ports'] = open_ports

    # Nicely print summary table
    print("\n=== Scan Results ===")
    print(f"{'IP':<16} {'MAC':<20} {'Open ports'}")
    print("-" * 60)
    for d in devices:
        ports_str = ",".join(map(str, d['open_ports'])) if d.get('open_ports') else "-"
        print(f"{d['ip']:<16} {d['mac']:<20} {ports_str}")

    # Optionally save
    if args.save:
        with open(args.save, "w") as f:
            json.dump({"network": args.network, "scan_time": time.ctime(), "devices": devices}, f, indent=2)
        print(f"\n[+] Results saved to {args.save}")

    elapsed = time.time() - start
    print(f"\nDone in {elapsed:.1f} seconds.")

if __name__ == "__main__":
    main()
