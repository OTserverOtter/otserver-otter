#!/usr/bin/env python3
"""Open-source mDNS / DNS-SD lab device powered by python-zeroconf (LGPL-2.1)."""

import os
import pathlib
import signal
import socket
import sys
import time

from zeroconf import ServiceInfo, Zeroconf

READY_FILE = pathlib.Path("/tmp/mdns-ready")
HOSTNAME = "edge-gw-lab.local."


def main() -> None:
    ip = os.environ.get("OTTER_MDNS_IP") or socket.gethostbyname(socket.gethostname())
    addr = socket.inet_aton(ip)
    zc = Zeroconf(interfaces=[ip])

    services = [
        ServiceInfo(
            type_="_opcua-tcp._tcp.local.",
            name="Edge Gateway OPC UA._opcua-tcp._tcp.local.",
            addresses=[addr],
            port=4840,
            properties={
                "mfg": "Acme Industrial",
                "model": "EdgeGW-200",
                "pn": "EGW200-01",
                "fw": "3.2.1",
                "ver": "1.4.0",
                "os": "Linux 6.1",
                "sn": "EGW-MDNS-0028",
                "path": "/UA/EdgeLab",
                "caps": "LDS,DA",
                "auth": "none",
                "txtvers": "1",
            },
            server=HOSTNAME,
        ),
        ServiceInfo(
            type_="_http._tcp.local.",
            name="Edge Gateway Web._http._tcp.local.",
            addresses=[addr],
            port=8080,
            properties={
                "path": "/ui",
                "tls": "false",
            },
            server=HOSTNAME,
        ),
        ServiceInfo(
            type_="_ssh._tcp.local.",
            name="Edge Gateway SSH._ssh._tcp.local.",
            addresses=[addr],
            port=22,
            properties={
                "os": "Linux 6.1",
            },
            server=HOSTNAME,
        ),
        ServiceInfo(
            type_="_mqtt._tcp.local.",
            name="Edge Gateway MQTT._mqtt._tcp.local.",
            addresses=[addr],
            port=1883,
            properties={
                "proto": "mqtt311",
            },
            server=HOSTNAME,
        ),
    ]

    for info in services:
        zc.register_service(info, allow_name_change=False)

    READY_FILE.write_text(f"{ip}\n", encoding="utf-8")
    print(
        f"mDNS / DNS-SD lab device (python-zeroconf) listening on {ip} as {HOSTNAME}",
        flush=True,
    )

    running = True

    def stop(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    try:
        while running:
            time.sleep(0.5)
    finally:
        READY_FILE.unlink(missing_ok=True)
        for info in services:
            zc.unregister_service(info)
        zc.close()


if __name__ == "__main__":
    sys.exit(main())
