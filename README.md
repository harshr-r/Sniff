# Sniff

`sniff` is a Unix-only packet sniffer MVP built with Python's standard library. It is designed to demonstrate a clean architecture for packet capture, protocol parsing, and CLI operation on Linux and macOS.

## Features

- Root privilege enforcement via `os.getuid() == 0`
- Raw socket capture for IPv4 traffic
- IPv4, TCP, and UDP parsing with type hints and docstrings
- Canonical hex/ASCII payload dumps
- Structured logging with timestamps and log levels
- CLI flags for interface binding and packet count limits

## Project Layout

- `main.py`: CLI entry point and argument parsing
- `core.py`: raw socket capture engine and packet dispatch
- `parsers.py`: IPv4, TCP, and UDP protocol parsers
- `utils.py`: hex/ASCII formatting helpers
- `exceptions.py`: custom exception hierarchy
- `__main__.py`: module execution entry point

## Requirements

- Python 3.9+
- Linux or macOS
- Root or sudo privileges to open raw sockets

## Usage

Run the CLI help:

```bash
python3 main.py --help
```

Capture packets with the default settings:

```bash
sudo python3 main.py
```

Capture a fixed number of packets:

```bash
sudo python3 main.py --count 10
```

Bind to a specific interface when the platform supports it:

```bash
sudo python3 main.py --interface en0
```

You can also execute the module directly:

```bash
sudo python3 __main__.py
```

## Notes

- The implementation uses only standard-library modules.
- Packet parsing is intentionally separated from the capture engine so IPv6 or additional transport protocols can be added later without redesigning the sniffer core.
- On platforms where interface binding is not supported, the engine logs a warning and continues unbound.