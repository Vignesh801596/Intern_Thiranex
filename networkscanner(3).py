#!/usr/bin/env python3
"""
Vulnerability Scanner - Mini Project
------------------------------------
A small, non-exploitative network assessment tool for authorized testing.

Features:
  * Resolve a hostname to an IP address
  * Scan a user-selected TCP port range
  * Grab basic service banners from open ports
  * Check basic HTTP security headers on common web ports
  * Save results as a JSON report

Usage:
  python3 networkscanner.py
  python3 networkscanner.py --target 192.0.2.10 --start-port 1 --end-port 1024

IMPORTANT:
Only scan systems/networks that you own or have explicit permission to assess.
This tool does not exploit vulnerabilities and does not prove that a host is secure.
"""

import argparse
import json
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from urllib.error import URLError, HTTPError
from urllib.request import Request, urlopen


DEFAULT_TIMEOUT = 0.7
MAX_PORT_RANGE = 4096
COMMON_WEB_PORTS = {80, 443, 8000, 8080, 8443}

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Helps enforce HTTPS connections.",
    "Content-Security-Policy": "Helps reduce the impact of content injection.",
    "X-Content-Type-Options": "Should commonly be set to 'nosniff'.",
    "X-Frame-Options": "Helps control whether the page can be framed.",
    "Referrer-Policy": "Controls how much referrer information is shared.",
}


def resolve_target(target):
    """Resolve a hostname or IP address and return its IPv4 address."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve target '{target}': {exc}") from exc


def port_scan(target_ip, start_port, end_port, timeout):
    """Check TCP ports in the inclusive range and return open port numbers."""
    open_ports = []

    print(f"\n[+] Scanning {target_ip}, TCP ports {start_port}-{end_port} ...")
    for port in range(start_port, end_port + 1):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            result = sock.connect_ex((target_ip, port))
            if result == 0:
                open_ports.append(port)
                print(f"    [OPEN] {port}/tcp")
        except OSError:
            # A port that cannot be reached is not reported as open.
            pass
        finally:
            sock.close()

    return open_ports


def banner_grab(target_ip, port, timeout):
    """Try to read a service banner without sending exploit payloads."""
    try:
        with socket.create_connection((target_ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)

            # Some services send a banner immediately after connection.
            try:
                data = sock.recv(1024)
            except socket.timeout:
                data = b""

            # For common web ports, send a minimal HTTP request if needed.
            if not data and port in COMMON_WEB_PORTS:
                request = (
                    f"HEAD / HTTP/1.0\r\n"
                    f"Host: {target_ip}\r\n"
                    f"User-Agent: Authorized-Mini-Scanner/1.0\r\n\r\n"
                )
                try:
                    sock.sendall(request.encode("ascii"))
                    data = sock.recv(2048)
                except (OSError, socket.timeout):
                    data = b""

            if data:
                return data.decode("utf-8", errors="replace").strip()[:500]
    except (OSError, socket.timeout):
        pass

    return "No banner returned"


def check_http_headers(target, port, timeout):
    """Inspect HTTP response headers for a small set of security headers."""
    scheme = "https" if port in {443, 8443} else "http"
    url = f"{scheme}://{target}:{port}/"
    request = Request(
        url,
        headers={"User-Agent": "Authorized-Mini-Scanner/1.0"},
        method="HEAD",
    )

    try:
        # The default TLS certificate verification remains enabled.
        with urlopen(request, timeout=max(timeout, 2.0)) as response:
            headers = response.headers
            status = response.status
    except HTTPError as exc:
        # An HTTP error still contains useful response headers.
        headers = exc.headers
        status = exc.code
    except (URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        return {
            "url": url,
            "status": "unavailable",
            "error": str(exc),
            "missing_security_headers": [],
        }

    missing = [
        name for name in SECURITY_HEADERS
        if name.lower() not in {key.lower() for key in headers.keys()}
    ]

    return {
        "url": url,
        "status": status,
        "server_header": headers.get("Server", "Not disclosed"),
        "missing_security_headers": missing,
        "header_notes": {
            name: SECURITY_HEADERS[name] for name in missing
        },
    }


def network_scan(target, start_port, end_port, timeout):
    """Run the scan and return a structured report."""
    target_ip = resolve_target(target)
    started = datetime.now(timezone.utc)
    start_clock = time.monotonic()

    try:
        canonical_name = socket.gethostbyaddr(target_ip)[0]
    except (socket.herror, socket.gaierror):
        canonical_name = target

    print("=" * 60)
    print("          VULNERABILITY SCANNER - MINI PROJECT")
    print("=" * 60)
    print(f"Target       : {target}")
    print(f"Resolved IP  : {target_ip}")
    print(f"Host name    : {canonical_name}")
    print(f"Started UTC  : {started.isoformat(timespec='seconds')}")
    print("=" * 60)

    open_ports = port_scan(target_ip, start_port, end_port, timeout)

    services = []
    print("\n[+] Grabbing service banners ...")
    for port in open_ports:
        banner = banner_grab(target_ip, port, timeout)
        services.append({"port": port, "protocol": "tcp", "banner": banner})
        print(f"    {port}/tcp: {banner.splitlines()[0][:160]}")

    web_checks = []
    web_ports = [port for port in open_ports if port in COMMON_WEB_PORTS]
    if web_ports:
        print("\n[+] Checking basic HTTP security headers ...")
        for port in web_ports:
            result = check_http_headers(target, port, timeout)
            web_checks.append(result)
            if result["status"] == "unavailable":
                print(f"    Port {port}: HTTP check unavailable ({result['error']})")
            else:
                missing = result["missing_security_headers"]
                print(f"    Port {port}: HTTP status {result['status']}")
                if missing:
                    print("    Missing headers: " + ", ".join(missing))
                else:
                    print("    Checked security headers are present.")
    else:
        print("\n[+] No common web ports were found in the selected range.")

    elapsed = round(time.monotonic() - start_clock, 2)
    finished = datetime.now(timezone.utc)

    report = {
        "tool": "Vulnerability Scanner - Mini Project",
        "scan_type": "TCP connect scan and basic HTTP header review",
        "target_input": target,
        "resolved_ip": target_ip,
        "hostname": canonical_name,
        "started_utc": started.isoformat(timespec="seconds"),
        "finished_utc": finished.isoformat(timespec="seconds"),
        "duration_seconds": elapsed,
        "port_range": {"start": start_port, "end": end_port},
        "open_ports": open_ports,
        "services": services,
        "http_security_header_checks": web_checks,
        "limitations": [
            "This tool performs basic checks only; it is not a full vulnerability scanner.",
            "A missing HTTP header is a review finding, not proof of an exploitable vulnerability.",
            "Service banners may be absent, incomplete, or inaccurate.",
            "No operating-system fingerprinting or exploit testing is performed.",
        ],
    }

    print("\n" + "=" * 60)
    print("SCAN SUMMARY")
    print("=" * 60)
    print(f"Open TCP ports : {len(open_ports)}")
    print(f"Web checks     : {len(web_checks)}")
    print(f"Duration       : {elapsed} seconds")
    print("=" * 60)

    return report


def save_report(report, filename):
    """Write the report to a JSON file."""
    with open(filename, "w", encoding="utf-8") as report_file:
        json.dump(report, report_file, indent=4)
    print(f"\n[+] Report saved to: {filename}")


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Basic vulnerability scanner for authorized assessments."
    )
    parser.add_argument("--target", help="Authorized hostname or IP address")
    parser.add_argument("--start-port", type=int, default=1)
    parser.add_argument("--end-port", type=int, default=1024)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--output", default=None, help="JSON report filename")
    return parser.parse_args()


def main():
    args = parse_arguments()

    target = args.target or input("Enter authorized target IP or hostname: ").strip()
    if not target:
        print("[-] Target cannot be empty.")
        return 1

    if not (1 <= args.start_port <= 65535):
        print("[-] Start port must be between 1 and 65535.")
        return 1
    if not (1 <= args.end_port <= 65535):
        print("[-] End port must be between 1 and 65535.")
        return 1
    if args.start_port > args.end_port:
        print("[-] Start port cannot be greater than end port.")
        return 1
    if args.end_port - args.start_port + 1 > MAX_PORT_RANGE:
        print(f"[-] For safety, scan at most {MAX_PORT_RANGE} ports at a time.")
        return 1
    if not (0.1 <= args.timeout <= 10):
        print("[-] Timeout must be between 0.1 and 10 seconds.")
        return 1

    try:
        report = network_scan(
            target, args.start_port, args.end_port, args.timeout
        )
        output_file = args.output or (
            "vulnerability_report_"
            + datetime.now().strftime("%Y%m%d_%H%M%S")
            + ".json"
        )
        save_report(report, output_file)
    except (ValueError, OSError) as exc:
        print(f"\n[-] Scan failed: {exc}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
