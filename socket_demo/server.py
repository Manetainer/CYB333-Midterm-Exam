#!/usr/bin/env python3
"""Simple TCP echo server.

Listens on a host/port, accepts one client at a time, and replies to each
message it receives with an acknowledgement. Press Ctrl+C to stop.

Usage:
    python server.py [--host 127.0.0.1] [--port 65432]
"""

import argparse
import logging
import socket

BUFFER_SIZE = 1024   # Max bytes to read per recv() call
ENCODING = "utf-8"   # Text encoding used on the wire

logging.basicConfig(level=logging.INFO, format="%(asctime)s [SERVER] %(message)s")
log = logging.getLogger(__name__)


def handle_client(conn: socket.socket, addr: tuple) -> None:
    """Read messages from one connected client until it disconnects."""
    log.info("Connected by %s:%s", *addr)
    with conn:  # Guarantees the client socket is closed when we're done
        while True:
            try:
                data = conn.recv(BUFFER_SIZE)
            except ConnectionResetError:
                log.warning("Client %s:%s reset the connection", *addr)
                break

            # An empty bytes object means the client closed its side cleanly
            if not data:
                log.info("Client %s:%s disconnected", *addr)
                break

            message = data.decode(ENCODING, errors="replace")
            log.info("Received: %r", message)

            reply = f"Server received: {message}"
            try:
                conn.sendall(reply.encode(ENCODING))  # sendall retries until all bytes are sent
            except BrokenPipeError:
                log.warning("Client %s:%s went away before reply", *addr)
                break


def run_server(host: str, port: int) -> None:
    """Create a listening socket and serve clients sequentially."""
    # AF_INET = IPv4, SOCK_STREAM = TCP
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_sock:
        # Allow quick restarts without "Address already in use" errors
        server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            server_sock.bind((host, port))
        except OSError as exc:
            log.error("Could not bind to %s:%s - %s", host, port, exc)
            return

        server_sock.listen()  # Start accepting connections
        log.info("Listening on %s:%s (Ctrl+C to stop)", host, port)

        try:
            while True:
                conn, addr = server_sock.accept()  # Blocks until a client connects
                handle_client(conn, addr)
        except KeyboardInterrupt:
            log.info("Shutting down")


def main() -> None:
    parser = argparse.ArgumentParser(description="Simple TCP echo server")
    parser.add_argument("--host", default="127.0.0.1", help="Interface to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=65432, help="Port to listen on (default: 65432)")
    args = parser.parse_args()
    run_server(args.host, args.port)


if __name__ == "__main__":
    main()
