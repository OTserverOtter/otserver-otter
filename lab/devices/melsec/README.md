# MELSEC discovery lab

From the Otter checkout root, run `./lab/test.sh` with Docker Engine, Compose and BuildKit.
The first build needs registry, GitHub and PyPI access. The existing lab runner starts the
simulators, runs the reference-client and Otter checks, and removes the containers and network.
Scan JSON and `compose.log` are under `lab/artifacts/`.

To start only the PLCs for manual checks from another container on the lab bridge:

```shell
docker compose -f lab/compose.yml up --build -d melsec_iq_r melsec_q
docker compose -f lab/compose.yml logs melsec_iq_r melsec_q
docker compose -f lab/compose.yml down
```

The PLCs share the existing internal bridge. No ports are published, and the simulator's HTTP
API is disabled. The Linux lab uses these two fixtures:

| Service | Address | TCP | UDP | Model / model code | Encoding |
| --- | --- | --- | --- | --- | --- |
| `melsec_iq_r` | `172.30.0.23` | 5000 | 5000 | `R08CPU` / `4801` | Binary |
| `melsec_q` | `172.30.0.24` | 5001 | 6000 | `Q02UCPU` / `0263` | Binary and ASCII |

Each service mounts its own upstream-format JSON file as `/plc.json`. Use
`plc.profile`, `plc.modelName` and `plc.modelCode` (a JSON integer), plus `server.enableTcp`,
`server.tcpPort`, `server.enableUdp`, `server.udpPort` and `server.dataCode` (`Binary`, `Ascii`
or `Auto`). The server detects 3E or 4E from the request; this version has no frame-only setting.
To add another instance, give it a separate config file and an unused lab IP and MAC in Compose.
Keep the checked-in fixtures unchanged when running the regression suite, which asserts their
exact identities and listeners.

## What the regression checks

- The independent `pymcprotocol` TCP client uses `read_cputype()` on both PLCs. It checks binary
  3E on both and ASCII 3E plus binary and ASCII 4E on the Q fixture.
- [Mitsubishi's SLMP Reference Manual, SH-080956ENG](https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh080956eng/sh080956engn.pdf),
  §5.6, defines `0101` / `0000` as Read Type Name for the access destination module. The test
  checks the model/code pairs from its table and compares the payload to the specified
  16-character, space-padded model name followed by a little-endian 16-bit binary code or four
  ASCII hex digits.
- Otter uses binary 3E only. The default sweep must report both TCP and UDP on the iQ-R,
  and only TCP 5001 on the Q fixture. A custom UDP 6000 endpoint must replace the Q sweep,
  and `--disable-melsec` must suppress MELSEC observations and port evidence even with that
  override. Otter must keep the model and code in destination-module `raw` evidence.

## Simulator selection and licensing

| Candidate | Evaluation |
| --- | --- |
| [PLC Sim (SLMP) v0.1.3](https://github.com/fa-yoshinobu/plc-sim-slmp-dotnet/tree/d50d9e769108ea2c8e264698c6849e7fbc4c5b11) | Selected. The headless .NET host builds unmodified on Linux and implements `0101`, configurable models and codes, 3E/4E, binary/ASCII and TCP/UDP. MIT; the image retains the upstream notice at `/app/PLC-Sim-LICENSE`. |
| [PortDock PLC Simulator](https://portdock.dev/en/plc-simulator/docs/) | Documents `0101` and all requested wire modes, but its published simulator is a Windows GUI. GPL-3.0. |
| [Dreamine Mitsubishi MC](https://github.com/CodeMaru-Dreamine/Dreamine.PLC.Mitsubishi.MC) | MIT; documents binary 3E TCP/UDP simulation for word reads and writes. Its server documentation does not list `0101`. |
| [pymcprotocol 0.3.0](https://github.com/senrust/pymcprotocol) | MIT; used as the independent reference client, not a simulator. The installed wheel includes its license. |

The fixture does not need a Mitsubishi software license. Retain the MIT notices if redistributing
the simulator or client; the base images have their own notices.

## Limits

The simulator serves configured identities. It cannot establish physical PLC timing, connection
limits, CPU/module routing or firmware behavior. Some physical listeners and simulator profiles,
such as Q built-in Ethernet, may reject `0101`; the Q fixture uses a QJ71E71-100 Ethernet-module
profile. `Auto` is a simulator convenience; test physical listeners with their configured
encoding. The reference client exercises TCP; the automated Otter check covers UDP using binary
3E. This lab does not certify other commands, physical hardware, or native Windows discovery.
