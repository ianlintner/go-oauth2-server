#!/usr/bin/env python3
"""Fail closed when a loopback port is already occupied.

Used by scripts/conformance-run.sh before the runner binds its mock IdP or
logout receiver: a stray listener would answer for the harness and make the
round trip appear to pass against the wrong service.
"""
import argparse
import socket
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        print(f"port {args.port} is outside 1..65535", file=sys.stderr)
        return 2
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        if sock.connect_ex(("127.0.0.1", args.port)) == 0:
            print(f"127.0.0.1:{args.port} is already in use", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
