# Python Networking Scripts

Two small projects that use Python's standard `socket` library. No third-party dependencies (Python 3.9+).

## socket_demo/ - TCP client and server

A basic echo server and a client that connects to it.

```
python socket_demo/server.py                      # terminal 1
python socket_demo/client.py "Hello" "Second"     # terminal 2
```

Both accept `--host` and `--port` (default `127.0.0.1:65432`).

## port_scanner/ - TCP port scanner

A multithreaded TCP connect scanner that reports ports as open, closed or filtered.

```
cd port_scanner
python port_scanner.py 127.0.0.1 -p 21,22,80,443 -v
python port_scanner.py localhost -p 1-1024
python port_scanner.py scanme.nmap.org -p 22,80,443,9929 -v
python run_tests.py        # runs every documented test case
```

`test_results.txt` holds output from a sample run of `run_tests.py`.

### Authorized targets only

The scanner refuses every host except `localhost`, `127.0.0.1` and
`scanme.nmap.org` (a host the Nmap project provides for testing scanners).
Only scan systems you own or have explicit permission to scan.
