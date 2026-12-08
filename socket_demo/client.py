#!/usr/bin/env python3
"""Simple TCP client.

Connects to the server, sends one or more messages, and prints each reply.

Usage:
    python client.py [--host 127.0.0.1] [--port 65432] [message ...]

With no messages given, a default greeting is sent.
"""

import argparse
import socket
import sys

BUFFER_SIZE = 1024
ENCODING = "utf-8"
TIMEOUT_SECONDS = 5  # Don't hang forever if the server stops responding


def port_number(value: str) -> int:
    """argparse type: accept only valid TCP port numbers (1-65535)."""
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not a number") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port {port} is out of range (1-65535)")
    return port


def run_client(host: str, port: int, messages: list[str]) -> int:
    """Connect to the server, exchange messages, and return an exit code."""
    try:
        # create_connection resolves the host and handles IPv4/IPv6 for us
        with socket.create_connection((host, port), timeout=TIMEOUT_SECONDS) as sock:
            print(f"[CLIENT] Connected to {host}:{port}")

            for message in messages:
                sock.sendall(message.encode(ENCODING))
                print(f"[CLIENT] Sent: {message!r}")

                reply = sock.recv(BUFFER_SIZE)
                if not reply:
                    print("[CLIENT] Server closed the connection", file=sys.stderr)
                    return 1
                print(f"[CLIENT] Received: {reply.decode(ENCODING, errors='replace')!r}")

    except ConnectionRefusedError:
        print(f"[CLIENT] Connection refused - is the server running on {host}:{port}?", file=sys.stderr)
        return 1
    except socket.timeout:
        print(f"[CLIENT] Timed out after {TIMEOUT_SECONDS}s", file=sys.stderr)
        return 1
    except socket.gaierror as exc:
        print(f"[CLIENT] Could not resolve host {host!r}: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"[CLIENT] Socket error: {exc}", file=sys.stderr)
        return 1

    print("[CLIENT] Connection closed")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Simple TCP client")
    parser.add_argument("--host", default="127.0.0.1", help="Server address (default: 127.0.0.1)")
    parser.add_argument("--port", type=port_number, default=65432, help="Server port (default: 65432)")
    parser.add_argument("messages", nargs="*", default=["Hello, server!"], help="Messages to send")
    args = parser.parse_args()
    sys.exit(run_client(args.host, args.port, args.messages))


if __name__ == "__main__":
    main()
