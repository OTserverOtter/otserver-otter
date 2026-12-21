#!/usr/bin/env python3
"""Small independent HTTPS inventory fixture; keys exist only in the container."""

import json
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

AGENT = {"id": "550e8400-e29b-41d4-a716-446655440025", "version": "1.0.0"}
INVENTORY = {
    "schema": "micro-otter.inventory",
    "schema_version": 1,
    "agent": AGENT,
    "identity": {"hostname": "third-party-micro-otter", "manufacturer": "Lab fixture", "model": "Independent endpoint"},
    "network": {"interfaces": [{"name": "eth0", "mac": "02:00:00:00:00:25",
                                 "addresses": [{"ip": "172.30.0.25", "prefix": 24}]}]},
}
ROOT = {
    "schema": "micro-otter.root",
    "schema_version": 1,
    "agent": AGENT,
    "endpoints": ["/api/v1/all"],
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = {"/": ROOT, "/api/v1/all": INVENTORY}.get(self.path)
        if body is None:
            self.send_error(404)
            return
        data = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Micro-Otter-Encryption", "pq-tls-1.3")
        self.send_header("Micro-Otter-Auth-Mode", "none")
        self.end_headers()
        self.wfile.write(data)


def main():
    subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-out", "key.pem"], check=True)
    subprocess.run(
        ["openssl", "req", "-new", "-x509", "-key", "key.pem", "-out", "cert.pem",
         "-days", "1", "-subj", "/CN=micro-otter-lab", "-addext", "subjectAltName=IP:172.30.0.25",
         "-addext", "extendedKeyUsage=serverAuth"],
        check=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("cert.pem", "key.pem")
    server = HTTPServer(("0.0.0.0", 7984), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
