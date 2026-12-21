"""Independent CDP advertisements and assertions for the isolated Linux lab."""

from scapy.all import Dot3, LLC, SNAP, sendp
from scapy.contrib.cdp import (
    CDPAddrRecordIPv4,
    CDPMsgDeviceID,
    CDPMsgMgmtAddr,
    CDPMsgNativeVLAN,
    CDPMsgPlatform,
    CDPMsgPortID,
    CDPv2_HDR,
)

PASSIVE_MAC = "02:00:00:00:00:FD"
INVALID_MAC = "02:00:00:00:00:FC"
MANAGEMENT_IP = "192.0.2.9"


def advertisement(source: str, checksum: int | None = None):
    return (
        Dot3(src=source, dst="01:00:0c:cc:cc:cc")
        / LLC(dsap=0xAA, ssap=0xAA, ctrl=3)
        / SNAP(OUI=0x00000C, code=0x2000)
        / CDPv2_HDR(
            ttl=180,
            cksum=checksum,
            msg=[
                CDPMsgDeviceID(val="passive-switch"),
                CDPMsgPortID(iface="GigabitEthernet1/0/2"),
                CDPMsgPlatform(val="Lab CDP switch1"),
                CDPMsgNativeVLAN(vlan=42),
                CDPMsgMgmtAddr(addr=[CDPAddrRecordIPv4(addr=MANAGEMENT_IP)]),
            ],
        )
    )


def emit(stop) -> None:
    packets = [advertisement(PASSIVE_MAC), advertisement(INVALID_MAC, checksum=0)]
    while not stop.wait(0.5):
        sendp(packets, iface="eth0", verbose=False)


def assert_full(result: dict, scanner_mac: str, siemens_mac: str) -> None:
    devices = {device["macAddress"]: device for device in result["devices"]}
    assert INVALID_MAC not in devices
    passive = devices[PASSIVE_MAC]
    observation = next(item for item in passive["observations"] if item["source"] == "cdp")
    raw = observation["raw"]
    assert raw["acquisition"]["mechanism"] == "passive-announcement"
    assert raw["deviceId"] == "passive-switch"
    assert raw["portId"] == "GigabitEthernet1/0/2"
    assert raw["platform"] == "Lab CDP switch1"
    assert raw["inventory"]["nativeVlan"] == 42
    assert raw["inventory"]["managementAddresses"][0]["address"] == "C0000209"
    assert observation.get("ipAddress") is None
    assert not any(MANAGEMENT_IP in item.get("ipAddresses", []) for item in result["devices"])
    links = [link for link in result["links"] if link["source"] == "cdp"]
    assert len(links) == 1
    assert links[0]["local"]["macAddress"] == scanner_mac
    assert links[0]["remote"]["macAddress"] == PASSIVE_MAC
    assert links[0]["remote"]["portId"] == "GigabitEthernet1/0/2"
    snmp = next(item for item in devices[siemens_mac]["observations"] if item["source"] == "snmp")
    neighbor, = snmp["raw"]["cdpNeighbors"]
    assert neighbor["deviceId"] == "mib-only-switch"
    assert neighbor["address"] == "C0000209"
    assert neighbor["portId"] == "GigabitEthernet1/0/1"
    assert neighbor["nativeVlan"] == 42


def assert_disabled(result: dict) -> None:
    assert all(
        observation["source"] != "cdp"
        and not (observation.get("raw") or {}).get("cdpNeighbors")
        for device in result["devices"]
        for observation in device["observations"]
    )
    assert not any(link["source"] == "cdp" for link in result["links"])
