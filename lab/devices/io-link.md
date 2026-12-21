# IO-Link discovery fixtures

Run both fixtures as part of `./lab/test.sh` on the isolated Linux lab bridge.

- **PROFINET:** The existing Scapy responder advertises an IO-Link master at API `0x4E01`, slot 2,
  subslot 1. Its read-only master and port records use SICK's
  [SIG200 PROFINET manual 8017853](https://www.sick.com/media/docs/2/62/162/operating_instructions_sensor_integration_gateway_sig200_profinet_en_im0086162.pdf),
  sections 7.1.2.1.2.3 and 7.1.2.2.1.9. S1 has live device communication; S2 reports IO-Link mode
  without device communication; S3 and S4 report no device. This is SICK's record indexing.
- **EtherNet/IP:** A separate instance of the pinned OpENer adapter at `172.30.0.26` uses the
  SIG200 identity and read-only PortStatus callback from SICK's
  [SIG200 EtherNet/IP manual 8016629](https://www.sick.com/media/docs/7/87/887/operating_instructions_sensor_integration_gateway_sig200_ethernet_iptm_r_en_im0090887.pdf),
  tables 13, 33, and 37. The hash-pinned pycomm3 client checks CIP Identity and all four statuses
  before Otter scans. S1 is running; S2 through S4 report no device.

The scanner must export one connected device per fixture and preserve its port and reported IDs.
`--no-io-link` suppresses the IO-Link evidence while the same scan still collects PNIO I&M and CIP
Identity. These fixed records exercise protocol handling and evidence scoping; they do not
reproduce IO-Link timing, configuration services, or hardware behavior.
