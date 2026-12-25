# DPWS / WS-Discovery lab fixture

This fixture runs an unmodified open-source OASIS DPWS 1.1 and WS-Discovery 1.1 device powered by
[`sdc11073` 3.0.0](https://github.com/Draegerwerk/sdc11073) (MIT License) on the internal lab bridge.

| Service | Address | MAC | Protocol |
| --- | --- | --- | --- |
| `dpws` | `172.30.0.27` | `02:00:00:00:00:27` | WS-Discovery 1.1 (UDP/3702) + DPWS 1.1 `WS-Transfer Get` (HTTP) |

Configured DPWS metadata:

- `ThisModel`: `Manufacturer="Schneider Electric"`, `ModelName="Modicon M580"`,
  `ModelNumber="BMEP582040"`, `ManufacturerUrl`, `ModelUrl`, `PresentationUrl`
- `ThisDevice`: `FriendlyName="M580-LAB-01"`, `FirmwareVersion="4.10"`,
  `SerialNumber="SE-M580-LAB001"`
- `Relationship`: `Host` + `Hosted` services advertised by `sdc11073` `SdcProvider`

## What the regression checks

- Active multicast WS-Discovery `Probe` on UDP 3702 discovers `172.30.0.27` within the target set
  and retrieves `EndpointReference`, `Types`, `Scopes`, `XAddrs`, and `MetadataVersion`.
- Active HTTP `WS-Transfer Get` against the target-scoped `XAddr` retrieves `ThisModel`,
  `ThisDevice`, and `Relationship` (`Hosted` services) and maps them onto existing OTserver fields
  (`name`, `vendor`, `model`, `catalogNumber`, `firmwareVersion`, `serialNumber`, `protocols`).
- `--no-dpws` suppresses both WS-Discovery and DPWS metadata observations/ports.
- `--no-arp` emits an endpoint-scoped unresolved `dpws` observation without inventing a MAC address.
