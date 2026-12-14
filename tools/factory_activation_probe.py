#!/usr/bin/env python3
"""factory_activation_probe - read-only measurement of mobileactivationd's
Options[FactoryActivation] branch on iOS 27.

On 24B156 the lockdown dispatcher reads a top-level Options dictionary but
consumes only Options[FactoryActivation] (boolValue).  For
CreateActivationInfoRequest and CreateTunnel1ActivationInfoRequest the true
value selects createActivationInfoWithCompletionBlock: and returns a factory
activation-info Value: ActivationInfoComplete, ActivationInfoXML,
FairPlayCertChain and FairPlaySignature - without a tunnel, DRM handshake or
network.  The false/absent path stays on the session route and fails with
"Failed to establish session."

This tool sends both commands with and without the key, prints the reply
shape and re-reads activation state.  It does not submit records and does not
write to the device.

The returned Value carries device identifiers.  Do not commit or publish it.

Tested against: iPhone13,2 (A14), iOS 27.2.1 (24B156), Unactivated, over USB.

Usage:
    python tools/factory_activation_probe.py [--udid UDID]

If more than one device is connected, select one with --udid or DEVICE_UDID.

Requires: pymobiledevice3
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys

from pymobiledevice3.lockdown import create_using_usbmux

SERVICE = "com.apple.mobileactivationd"
COMMANDS = ("CreateActivationInfoRequest", "CreateTunnel1ActivationInfoRequest")


def shape(value):
    """Describe a plist structure without printing identifier strings."""
    if isinstance(value, dict):
        return {str(k): shape(v) for k, v in value.items()}
    if isinstance(value, list):
        return [shape(v) for v in value[:4]] + (["..."] if len(value) > 4 else [])
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    return type(value).__name__


async def measure(ld, command, options):
    payload = {"Command": command}
    if options is not None:
        payload["Options"] = options
    async with await ld.start_lockdown_service(SERVICE) as svc:
        reply = await asyncio.wait_for(svc.send_recv_plist(payload), timeout=20)
    if isinstance(reply, dict) and isinstance(reply.get("Value"), dict):
        body = shape(reply["Value"])
    elif isinstance(reply, dict) and "Error" in reply:
        body = str(reply["Error"])[:240]
    else:
        body = shape(reply)
    return body


async def state(ld):
    out = {}
    for key in ("ActivationState", "BrickState"):
        try:
            out[key] = await ld.get_value(key=key)
        except Exception as exc:  # noqa: BLE001
            out[key] = f"<{type(exc).__name__}>"
    return out


async def amain(args) -> int:
    udid = args.udid or os.environ.get("DEVICE_UDID")
    ld = await create_using_usbmux(serial=udid)
    try:
        print("[*] initial:", await state(ld))
        for command in COMMANDS:
            for options in (None, {"FactoryActivation": 1}):
                label = "no options" if options is None else "FactoryActivation=1"
                print(f"\n== {command} / {label} ==")
                try:
                    print(await measure(ld, command, options))
                except Exception as exc:  # noqa: BLE001
                    print(f"<{type(exc).__name__}: {exc}>")
        print("\n[*] after:", await state(ld))
    finally:
        await ld.close()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--udid", help="device UDID (default: DEVICE_UDID or the only device)")
    return asyncio.run(amain(parser.parse_args()))


if __name__ == "__main__":
    sys.exit(main())
