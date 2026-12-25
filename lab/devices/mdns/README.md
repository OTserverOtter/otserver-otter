# mDNS / DNS-SD lab fixture

This fixture runs an unmodified open-source RFC 6762 / RFC 6763 mDNS and DNS-SD responder powered by
[`python-zeroconf` 0.136.2](https://github.com/python-zeroconf/python-zeroconf) on the internal lab
bridge.

| Service | Address | MAC | Protocol |
| --- | --- | --- | --- |
| `mdns` | `172.30.0.28` | `02:00:00:00:00:28` | mDNS / DNS-SD (UDP/5353, multicast `224.0.0.251`) |

Advertised services and TXT metadata:

- Hostname: `edge-gw-lab.local`
- `_opcua-tcp._tcp.local` (TCP 4840): `mfg=Acme Industrial`, `model=EdgeGW-200`, `pn=EGW200-01`,
  `fw=3.2.1`, `ver=1.4.0`, `os=Linux 6.1`, `sn=EGW-MDNS-0028`, `path=/UA/EdgeLab`, `caps=LDS,DA`,
  `auth=none`, `txtvers=1`
- `_http._tcp.local` (TCP 8080): `path=/ui`, `tls=false`
- `_ssh._tcp.local` (TCP 22): `os=Linux 6.1`
- `_mqtt._tcp.local` (TCP 1883): `proto=mqtt311`

## What the regression checks

- Active mDNS / DNS-SD browse (`_services._dns-sd._udp.local` + service PTR/SRV/TXT/A resolution)
  discovers `172.30.0.28` within the target set and maps existing OTserver fields (`hostname`,
  `name`, `vendor`, `model`, `partNumber`, `firmwareVersion`, `softwareVersion`, `operatingSystem`,
  `serialNumber`, `protocols`).
- Service & protocol discovery emits target-scoped listeners (`opc-ua`, `http`, `ssh`, `mqtt`,
  `mdns`) with observed TXT `path` routes while keeping unmapped TXT keys (`caps`, `auth`, `tls`,
  `proto`, `txtvers`) in `raw`.
- `--no-mdns` suppresses mDNS observations and ports.
- `--no-arp` emits an endpoint-scoped unresolved `mdns` observation without inventing a MAC address.
