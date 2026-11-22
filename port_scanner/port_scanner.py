#!/usr/bin/env python3
"""A multithreaded TCP connect() port scanner restricted to authorized targets.

AUTHORIZED TARGETS ONLY:
    * localhost / 127.0.0.1  (your own machine)
    * scanme.nmap.org        (a host the Nmap project provides for scan testing)

Any other host is refused before a single packet is sent.

Usage examples:
    python port_scanner.py 127.0.0.1 -p 21,22,80,443 -v
    python port_scanner.py localhost -p 1-1024
    python port_scanner.py scanme.nmap.org -p 22,80,443,9929 -v

Exit codes: 0 = scan completed, 1 = runtime error (e.g. DNS failure),
            2 = invalid input (bad host or port specification).
"""

import argparse
import errno
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Hosts this tool is allowed to scan. Everything else is rejected.
AUTHORIZED_HOSTS = frozenset({"localhost", "127.0.0.1", "scanme.nmap.org"})
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1"})

MIN_PORT, MAX_PORT = 1, 65535
DEFAULT_TIMEOUT = 1.0     # seconds to wait per port
DEFAULT_THREADS = 100     # concurrent connection attempts
MAX_REMOTE_PORTS = 1000   # be a polite guest on scanme.nmap.org

# Port states
OPEN, CLOSED, FILTERED = "open", "closed", "filtered"

# connect_ex() error codes that mean "nothing answered" rather than "refused".
# getattr() keeps this portable: not every errno exists on every OS.
_FILTERED_ERRNOS = {
    getattr(errno, name)
    for name in ("EAGAIN", "EWOULDBLOCK", "ETIMEDOUT", "EHOSTUNREACH",
                 "ENETUNREACH", "WSAETIMEDOUT", "WSAEHOSTUNREACH")
    if hasattr(errno, name)
}


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def validate_host(host: str) -> str:
    """Return the normalized host if it is authorized, else raise ValueError."""
    normalized = host.strip().lower()
    if normalized not in AUTHORIZED_HOSTS:
        allowed = ", ".join(sorted(AUTHORIZED_HOSTS))
        raise ValueError(
            f"'{host}' is not an authorized target. Allowed targets: {allowed}"
        )
    return normalized


def parse_ports(spec: str) -> list[int]:
    """Turn a spec like '22,80,8000-8010' into a sorted list of unique ports.

    Raises ValueError with a human-readable message for any invalid input.
    """
    if not spec or not spec.strip():
        raise ValueError("port specification is empty")

    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"empty entry in port specification '{spec}'")

        try:
            if "-" in part:
                start_text, end_text = part.split("-", 1)
                start, end = int(start_text), int(end_text)
            else:
                start = end = int(part)
        except ValueError:
            raise ValueError(f"'{part}' is not a valid port or port range") from None

        for value in (start, end):
            if not MIN_PORT <= value <= MAX_PORT:
                raise ValueError(
                    f"port {value} is out of range ({MIN_PORT}-{MAX_PORT})"
                )
        if start > end:
            raise ValueError(f"invalid range '{part}': start is greater than end")

        ports.update(range(start, end + 1))

    return sorted(ports)


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def resolve_host(host: str) -> str:
    """Resolve a hostname to an IPv4 address. Raises socket.gaierror on failure."""
    return socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]


def scan_port(ip: str, port: int, timeout: float) -> tuple[int, str]:
    """Attempt a TCP connection to one port and classify the result.

    open     - the three-way handshake completed
    closed   - the host actively refused (RST received)
    filtered - no answer / unreachable (typically a firewall drop)
    """
    try:
        # The context manager guarantees the socket is closed, even on errors.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))  # returns an errno instead of raising
    except socket.timeout:
        return port, FILTERED
    except OSError:
        return port, FILTERED

    if result == 0:
        return port, OPEN
    if result == errno.ECONNREFUSED or result == getattr(errno, "WSAECONNREFUSED", -1):
        return port, CLOSED
    if result in _FILTERED_ERRNOS:
        return port, FILTERED
    return port, FILTERED  # any other error: treat as not reachable


def scan_ports(ip: str, ports: list[int], timeout: float, threads: int) -> dict[int, str]:
    """Scan many ports concurrently and return {port: state}."""
    results: dict[int, str] = {}
    workers = max(1, min(threads, len(ports)))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(scan_port, ip, p, timeout) for p in ports]
        for future in as_completed(futures):
            port, state = future.result()
            results[port] = state
    return results


def service_name(port: int) -> str:
    """Look up the well-known service name for a port, or '-' if unknown."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "-"


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def print_report(host: str, ip: str, results: dict[int, str],
                 elapsed: float, verbose: bool) -> None:
    """Print a table of results followed by a summary."""
    counts = {s: sum(1 for v in results.values() if v == s)
              for s in (OPEN, CLOSED, FILTERED)}

    print(f"\nScan report for {host} ({ip})")
    print(f"{'PORT':<8}{'STATE':<10}SERVICE")
    print("-" * 32)
    for port in sorted(results):
        state = results[port]
        # By default only open ports are listed; -v lists every scanned port.
        if verbose or state == OPEN:
            print(f"{port:<8}{state:<10}{service_name(port)}")
    if counts[OPEN] == 0 and not verbose:
        print("(no open ports found)")

    print("-" * 32)
    print(f"Scanned {len(results)} ports in {elapsed:.2f}s: "
          f"{counts[OPEN]} open, {counts[CLOSED]} closed, {counts[FILTERED]} filtered")


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="TCP port scanner for authorized targets only "
                    "(localhost, 127.0.0.1, scanme.nmap.org).")
    parser.add_argument("host", help="target host (localhost, 127.0.0.1 or scanme.nmap.org)")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="ports to scan, e.g. '80', '22,80,443', '1-1024', "
                             "'22,8000-8100' (default: 1-1024)")
    parser.add_argument("-t", "--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help=f"seconds to wait per port (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--threads", type=int, default=DEFAULT_THREADS,
                        help=f"concurrent connections (default: {DEFAULT_THREADS})")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="list closed and filtered ports too, not just open ones")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    # --- Validate everything BEFORE touching the network ---
    try:
        host = validate_host(args.host)
        ports = parse_ports(args.ports)
        if args.timeout <= 0:
            raise ValueError("timeout must be greater than 0")
        if args.threads < 1:
            raise ValueError("threads must be at least 1")
        if host not in LOCAL_HOSTS and len(ports) > MAX_REMOTE_PORTS:
            raise ValueError(
                f"scanning more than {MAX_REMOTE_PORTS} ports on a remote host is "
                f"not allowed (requested {len(ports)})")
    except ValueError as exc:
        parser.error(str(exc))  # prints usage + message, exits with code 2

    # --- Resolve the hostname ---
    try:
        ip = resolve_host(host)
    except socket.gaierror as exc:
        print(f"Error: could not resolve '{host}': {exc.strerror or exc}", file=sys.stderr)
        print("Check your network/DNS connection and try again.", file=sys.stderr)
        return 1

    print(f"Starting scan of {host} ({ip}): {len(ports)} port(s), "
          f"timeout {args.timeout}s, {min(args.threads, len(ports))} threads")

    # --- Scan ---
    start = time.perf_counter()
    try:
        results = scan_ports(ip, ports, args.timeout, args.threads)
    except KeyboardInterrupt:
        print("\nScan interrupted by user.", file=sys.stderr)
        return 1
    except OSError as exc:
        # e.g. "Too many open files" if the thread count exceeds OS limits
        print(f"Error: scan failed: {exc}", file=sys.stderr)
        return 1
    elapsed = time.perf_counter() - start

    print_report(host, ip, results, elapsed, args.verbose)
    return 0


if __name__ == "__main__":
    sys.exit(main())
