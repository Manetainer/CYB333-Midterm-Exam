#!/usr/bin/env python3
"""Run the documented test cases for port_scanner.py and print the output.

It starts two throwaway listeners on localhost (8080 and 8085) so the scanner
has known OPEN ports to find, then runs each test case in turn.

Usage:
    python run_tests.py              # run every test
    python run_tests.py --no-remote  # skip the scanme.nmap.org test
"""

import socket
import subprocess
import sys
import threading

LISTEN_PORTS = (8080, 8085)
SCANNER = [sys.executable, "port_scanner.py"]

TESTS = [
    ("1. Common ports on localhost (22, 21, 80, 443)",
     ["127.0.0.1", "-p", "21,22,80,443", "-v"]),
    ("2. Custom port range on localhost (8075-8090)",
     ["localhost", "-p", "8075-8090", "-v"]),
    ("3. Selected ports on scanme.nmap.org",
     ["scanme.nmap.org", "-p", "22,80,443,9929,31337", "-v", "-t", "2"]),
    ("4a. Invalid port: 0", ["127.0.0.1", "-p", "0"]),
    ("4b. Invalid port: 70000", ["127.0.0.1", "-p", "70000"]),
    ("4c. Invalid port: not a number", ["127.0.0.1", "-p", "abc"]),
    ("4d. Invalid range: start greater than end", ["127.0.0.1", "-p", "100-50"]),
    ("5a. Unauthorized host is refused", ["example.com", "-p", "80"]),
    ("5b. Unresolvable/unreachable host (DNS failure)",
     ["scanme.nmap.org", "-p", "80", "-t", "2"]),
    ("6a. Performance: 100 ports", ["127.0.0.1", "-p", "1-100"]),
    ("6b. Performance: 1024 ports", ["127.0.0.1", "-p", "1-1024"]),
    ("6c. Performance: 10000 ports", ["127.0.0.1", "-p", "1-10000"]),
    ("6d. Performance: 1024 ports, 1 thread", ["127.0.0.1", "-p", "1-1024", "--threads", "1"]),
]


def start_listener(port: int) -> socket.socket:
    """Open a listening socket and accept/close connections in the background."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen()

    def accept_loop() -> None:
        while True:
            try:
                conn, _ = srv.accept()
                conn.close()
            except OSError:
                return  # listener was closed

    threading.Thread(target=accept_loop, daemon=True).start()
    return srv


def main() -> None:
    skip_remote = "--no-remote" in sys.argv
    listeners = [start_listener(p) for p in LISTEN_PORTS]
    print(f"[harness] test listeners running on 127.0.0.1 ports {LISTEN_PORTS}\n")

    try:
        for title, args in TESTS:
            if skip_remote and "scanme.nmap.org" in args:
                continue
            cmd = SCANNER + args
            print("=" * 70)
            print(title)
            print("$ " + " ".join(["python", "port_scanner.py"] + args))
            print("=" * 70)
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                print(proc.stdout, end="")
                print(proc.stderr, end="")
                print(f"[exit code: {proc.returncode}]\n")
            except subprocess.TimeoutExpired:
                print("[test timed out after 120s]\n")
    finally:
        for srv in listeners:
            srv.close()


if __name__ == "__main__":
    main()
