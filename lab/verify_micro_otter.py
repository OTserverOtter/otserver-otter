#!/usr/bin/env python3
"""Verify the independent PQ endpoint and its scanner observations."""

import hashlib
import json
import os
import re
import ssl
import subprocess
import time

IP = "172.30.0.25"
MAC = "02:00:00:00:00:25"
INVENTORY = {
    "schema": "micro-otter.inventory",
    "schema_version": 1,
    "agent": {"id": "550e8400-e29b-41d4-a716-446655440025", "version": "1.0.0"},
    "identity": {
        "hostname": "third-party-micro-otter",
        "manufacturer": "Lab fixture",
        "model": "Independent endpoint",
    },
    "network": {
        "interfaces": [{
            "name": "eth0", "mac": "02:00:00:00:00:25",
            "addresses": [{"ip": "172.30.0.25", "prefix": 24}],
        }],
    },
}


def reference_client(ip=IP):
    command = [
        "openssl", "s_client", "-connect", f"{ip}:7984", "-tls1_3",
        "-groups", "X25519MLKEM768", "-showcerts", "-ign_eof",
        "-ignore_unexpected_eof",
    ]
    for attempt in range(30):
        response = subprocess.run(
            command, input=b"GET /api/v1/all HTTP/1.0\r\nHost: fixture\r\n\r\n",
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
        )
        if response.returncode == 0:
            break
        if attempt == 29:
            raise RuntimeError(f"independent client failed: {response.stderr.decode(errors='replace')}")
        time.sleep(0.5)
    text = response.stdout.decode("utf-8")
    assert "Protocol: TLSv1.3" in text
    assert "Negotiated TLS1.3 group: X25519MLKEM768" in text
    assert "Peer signature type: mldsa65" in text
    assert "HTTP/1.0 200 OK" in text
    match = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    assert match, "server did not send its certificate"
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(match.group())).hexdigest()
    body = text.split("\r\n\r\n", 1)[1]
    inventory, _ = json.JSONDecoder().raw_decode(body)
    assert inventory == INVENTORY
    return pin


def verify(scan, artifacts, run_id):
    pin = reference_client()
    flags = (
        "--no-protocols", "--no-profinet", "--no-snmp", "--no-lldp", "--no-cdp",
        "--micro-otter", "--micro-otter-auth-mode", "none", "--micro-otter-pin",
    )
    good_path = artifacts / f"micro-otter-good-pin-{run_id}.otserver.json"
    bad_path = artifacts / f"micro-otter-bad-pin-{run_id}.otserver.json"
    good = scan(good_path, [IP], *flags, f"{IP}={pin}")
    device = next(device for device in good["devices"] if device["macAddress"] == MAC)
    obs = next(obs for obs in device["observations"] if obs["source"] == "micro-otter")
    exported = obs["raw"]["microOtterInventory"]
    assert all(exported.get(key) == value for key, value in INVENTORY.items())
    assert obs["raw"]["trustMode"] == "pin"
    wrong = ("0" if pin[0] != "0" else "1") + pin[1:]
    rejected = scan(
        bad_path, [IP], *flags, f"{IP}={wrong}",
        expect_partial=True,
    )
    assert not any(
        obs["source"] == "micro-otter"
        for device in rejected["devices"]
        for obs in device["observations"]
    )
    assert not any(obs["source"] == "micro-otter" for obs in rejected.get("unresolved", []))
    assert any(
        "[micro-otter] FAIL" in warning
        and "does not match pinned fingerprint" in warning
        for warning in rejected["warnings"]
    )
    for path in (good_path, bad_path):
        os.chmod(path, 0o666)
    print("Micro-Otter virtual lab passed (OpenSSL PQ-TLS, inventory, certificate pinning).", flush=True)
