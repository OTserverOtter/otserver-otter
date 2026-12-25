#!/usr/bin/env python3
"""Open-source OASIS DPWS 1.1 / WS-Discovery 1.1 lab device powered by sdc11073 (MIT)."""

import os
import pathlib
import signal
import socket
import sys
import time
import uuid

from sdc11073.mdib import ProviderMdib
from sdc11073.provider import SdcProvider
from sdc11073.wsdiscovery import WSDiscovery
from sdc11073.xml_types.dpws_types import ThisDeviceType, ThisModelType

EPR_UUID = uuid.UUID("11112222-3333-4444-5555-666677778888")
READY_FILE = pathlib.Path("/tmp/dpws-ready")

MINIMAL_MDIB = b"""<?xml version="1.0" encoding="UTF-8"?>
<msg:GetMdibResponse SequenceId="urn:uuid:11112222-3333-4444-5555-666677778888"
                     xmlns:msg="http://standards.ieee.org/downloads/11073/11073-10207-2017/message"
                     xmlns:pm="http://standards.ieee.org/downloads/11073/11073-10207-2017/participant"
                     xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <msg:Mdib SequenceId="urn:uuid:11112222-3333-4444-5555-666677778888">
    <pm:MdDescription DescriptionVersion="0">
      <pm:Mds Handle="mds0" DescriptorVersion="0"/>
    </pm:MdDescription>
    <pm:MdState StateVersion="0">
      <pm:State xsi:type="pm:MdsState" DescriptorHandle="mds0" DescriptorVersion="0" StateVersion="0"/>
    </pm:MdState>
  </msg:Mdib>
</msg:GetMdibResponse>"""


def main() -> None:
    ip = os.environ.get("OTTER_DPWS_IP") or socket.gethostbyname(socket.gethostname())
    wsd = WSDiscovery(ip)
    wsd.start()

    mdib = ProviderMdib.from_string(MINIMAL_MDIB)
    this_model = ThisModelType(
        manufacturer="Schneider Electric",
        manufacturer_url="https://www.se.com",
        model_name="Modicon M580",
        model_number="BMEP582040",
        model_url="https://www.se.com/product/BMEP582040",
        presentation_url=f"http://{ip}/",
    )
    this_device = ThisDeviceType(
        friendly_name="M580-LAB-01",
        firmware_version="4.10",
        serial_number="SE-M580-LAB001",
    )
    provider = SdcProvider(
        wsd,
        this_model,
        this_device,
        mdib,
        epr=EPR_UUID,
        ssl_context_container=None,
    )
    provider.start_all(start_rtsample_loop=False)
    provider.publish()
    READY_FILE.write_text(f"{ip}\n", encoding="utf-8")
    print(
        f"DPWS 1.1 lab device (sdc11073) listening on {ip} with XAddrs={provider.get_xaddrs()}",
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
        provider.stop_all()
        wsd.stop()


if __name__ == "__main__":
    sys.exit(main())
