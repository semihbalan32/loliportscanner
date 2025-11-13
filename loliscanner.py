#!/usr/bin/env python3

import argparse
import socket
import sys
from typing import Iterable, Set


def parse_port_spec(spec: str) -> Iterable[int]:
    """
    Expand a comma-separated port specification into individual port numbers.

    Examples:
        "80" -> [80]
        "22,80,443" -> [22, 80, 443]
        "1-1024" -> [1, 2, ..., 1024]
        "20-25,80,443" -> [20, 21, 22, 23, 24, 25, 80, 443]
    """
    ports: Set[int] = set()
    for token in spec.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            start_str, end_str = token.split("-", maxsplit=1)
            try:
                start = int(start_str)
                end = int(end_str)
            except ValueError as exc:
                raise ValueError(f"Invalid port range '{token}'") from exc
            if start > end:
                raise ValueError(f"Invalid port range '{token}' (start > end)")
            _validate_port(start)
            _validate_port(end)
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(token)
            except ValueError as exc:
                raise ValueError(f"Invalid port '{token}'") from exc
            _validate_port(port)
            ports.add(port)
    return sorted(ports)


def _validate_port(port: int) -> None:
    if not (1 <= port <= 65535):
        raise ValueError(f"Port {port} out of range (1-65535)")


def scan_port(host: str, port: int, timeout: float) -> bool:
    """Return True if the TCP port is open on the remote host."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
    return result == 0


def resolve_host(host: str) -> str:
    """Resolve the host to ensure it is reachable."""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror as exc:
        raise RuntimeError(f"Unable to resolve host '{host}'") from exc


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loliscanner",
        description="loliscanner - a minimal TCP port scanner for the CLI.",
    )
    parser.add_argument(
        "host",
        help="Target host to scan (hostname or IPv4 address).",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default="1-1024",
        help="Ports to scan. Accepts single ports, comma lists, and ranges "
        "(default: 1-1024).",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=0.5,
        help="Socket timeout in seconds (default: 0.5).",
    )
    return parser


BANNER = r"""
 _       _ _ _____                                                
| |     (_) |  __ \                                               
| | ____ _| | |__) |__ _ _ __   __ _ _ __ ___   ___ _ __          
| |/ / _` | |  ___/ _ \ '__ \ / _` | '_ ` _ \ / _ \ '_ \         
|   < (_| | | |  |  __/ | | | (_| | | | | | |  __/ | | |         
|_|\_\__,_|_|_|   \___|_| |_|\__, |_| |_| |_|\___|_| |_|         
                               __/ |                            
                              |___/                             
""".strip("\n")


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        ports = parse_port_spec(args.ports)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        resolved = resolve_host(args.host)
    except RuntimeError as exc:
        parser.error(str(exc))

    print(BANNER)
    print(f"loliscanner scanning {args.host} ({resolved})...")
    total = len(ports)
    open_ports = []
    for index, port in enumerate(ports, start=1):
        try:
            is_open = scan_port(resolved, port, args.timeout)
        except OSError as exc:
            print(f"[!] Error scanning port {port}: {exc}")
            continue
        if is_open:
            print(f"[+] Port {port}/tcp is OPEN")
            open_ports.append(port)
        else:
            print(f"[-] Port {port}/tcp is closed ({index}/{total})", end="\r")

    print("")  # newline after potential carriage return.
    if open_ports:
        open_list = ", ".join(str(port) for port in open_ports)
        print(f"Open ports: {open_list}")
    else:
        print("No open ports found.")

    return 0


if __name__ == "__main__":
    sys.exit(main())


