#!/usr/bin/env python3
"""skip27 - read-only auditor for the iOS pre-activation service surface.

The interesting state for Activation Lock research is not a normal boot.  It is
the Hello / "iPhone Locked to Owner" state, where the device is `Unactivated`,
SpringBoard runs with the home path suppressed, and lockdownd exposes a small
allow-list of services.  This tool measures that surface and nothing else:

  state      read ProductVersion / BuildVersion / ActivationState / BrickState
  services   try to start every candidate lockdown service, report OK/InvalidService
  diag       send the read-only diagnostics_relay requests
  preboard   send CreateStashbag and record the reply shape
  syslog     capture the syslog relay for N seconds (process/launch evidence)
  snapshot   state + services + diag + preboard, written as one JSON report

Every operation is read-only.  There are no AFC writes, no image mounts, no
NVRAM writes and no restore calls in this file.  Destructive diagnostics
requests (Restart, Shutdown, Sleep, Purge, ClearNVRAM, NANDTask) are never sent.

Tested against: iPhone13,2 (A14), iOS 27.2.1 (24B156), Unactivated, over USB.

Usage:
    python tools/skip27.py state
    python tools/skip27.py services --all
    python tools/skip27.py diag
    python tools/skip27.py preboard
    python tools/skip27.py snapshot --out reports/

If more than one device is connected, select one with --udid or DEVICE_UDID.

Requires: pymobiledevice3
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import plistlib
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# The 13 services offered by lockdownd on iOS 27.2.1 while Unactivated.
# Measured with services --all; see docs/13-ios27-corpus-triage.md.
PREACTIVATION_SERVICES = [
    "com.apple.mobileactivationd",
    "com.apple.afc",
    "com.apple.mobile.heartbeat",
    "com.apple.mobile.diagnostics_relay",
    "com.apple.pcapd",
    "com.apple.syslog_relay",
    "com.apple.mobile.notification_proxy",
    "com.apple.mobile.insecure_notification_proxy",
    "com.apple.os_trace_relay",
    "com.apple.mobile.mobile_image_mounter",
    "com.apple.preboardservice_v2",
    "com.apple.crashreportmover",
    "com.apple.crashreportcopymobile",
]

# Services that would matter for the public iOS 27 app-runtime escapes.  If any
# of these start before activation, an app-free path exists; all of them are
# expected to fail on the Hello session.
APP_RUNTIME_SERVICES = [
    "com.apple.mobile.installation_proxy",
    "com.apple.springboardservices",
    "com.apple.mobile.house_arrest",
    "com.apple.streaming_zip_conduit",
    "com.apple.atc",
    "com.apple.airtraffic",
    "com.apple.coremedia.mediaplaybackd.bytestream.xpc",
    "com.apple.mobile.file_relay",
    "com.apple.mobilesync",
    "com.apple.mobile.sync_data_class",
    "com.apple.mobilebackup2",
    "com.apple.mobile.software_update",
]

DIAG_REQUESTS = [
    ("All", {"Request": "All"}),
    ("Battery", {"Request": "Battery"}),
    ("EnhancedBattery", {"Request": "EnhancedBattery"}),
    ("Power", {"Request": "Power"}),
    ("DiagnosticInformation", {"Request": "DiagnosticInformation"}),
    ("MobileGestalt", {"Request": "MobileGestalt", "MobileGestaltKeys": [
        "ProductType", "BuildVersion", "ProductVersion", "DeviceClass",
        "InDiagnosticsMode", "BasebandStatus", "ActivationProtocol",
        "HasBaseband", "FusingStatus",
    ]}),
    ("IORegistry:chosen", {"Request": "IORegistry", "CurrentPlane": "IODeviceTree",
                           "EntryName": "chosen"}),
    ("IORegistry:platform", {"Request": "IORegistry", "CurrentPlane": "IOService",
                             "EntryClass": "IOPlatformExpertDevice"}),
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def console(text: str = "") -> None:
    print(text, flush=True)


def redact(value):
    """Keep reports free of per-device identifiers by default."""
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items()
                if k not in {"UniqueDeviceID", "SerialNumber", "ECID",
                             "InternationalMobileEquipmentIdentity",
                             "MobileEquipmentIdentifier", "udid"}}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def write_report(data: dict, path: Path | None) -> Path:
    if path is None:
        path = Path(f"skip27-{time.strftime('%Y%m%d-%H%M%S')}.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    return path


def serialize(value):
    if isinstance(value, (bytes, bytearray)):
        return {"bytes": len(value), "hex": bytes(value[:64]).hex()}
    if isinstance(value, dict):
        return {str(k): serialize(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [serialize(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)[:400]


async def connect(udid: str | None):
    from pymobiledevice3.lockdown import create_using_usbmux
    return await create_using_usbmux(serial=udid, autopair=False)


async def read_state(ld) -> dict:
    out = {}
    for key in ("ProductType", "ProductVersion", "BuildVersion",
                "ActivationState", "BrickState"):
        try:
            out[key] = await ld.get_value(key=key)
        except Exception as exc:  # noqa: BLE001
            out[key] = f"ERR {type(exc).__name__}: {exc}"
    return out


async def cmd_state(args) -> int:
    ld = await connect(args.udid)
    try:
        state = await read_state(ld)
    finally:
        await ld.close()
    width = max(len(k) for k in state)
    for key, value in state.items():
        console(f"{key:<{width}} = {value}")
    if args.json:
        p = write_report({"ts": utc_now(), "kind": "state", "state": state}, Path(args.json))
        console(f"[*] wrote {p}")
    return 0


async def probe_service(ld, name: str) -> dict:
    record = {"service": name}
    started = time.monotonic()
    try:
        svc = await asyncio.wait_for(ld.start_lockdown_service(name), timeout=10)
        record["verdict"] = "OK"
        try:
            await asyncio.wait_for(svc.close(), timeout=3)
        except Exception:  # noqa: BLE001
            pass
    except Exception as exc:  # noqa: BLE001
        record["verdict"] = type(exc).__name__
        record["error"] = str(exc)[:200]
    record["secs"] = round(time.monotonic() - started, 2)
    return record


async def cmd_services(args) -> int:
    names = list(PREACTIVATION_SERVICES)
    if args.all:
        names += [n for n in APP_RUNTIME_SERVICES if n not in names]
    ld = await connect(args.udid)
    rows = []
    try:
        for name in names:
            row = await probe_service(ld, name)
            rows.append(row)
            console(f"  {row['verdict']:<22} {name}")
    finally:
        await ld.close()
    offered = [r["service"] for r in rows if r["verdict"] == "OK"]
    console(f"\n== offered {len(offered)} of {len(rows)}")
    if args.json:
        p = write_report({"ts": utc_now(), "kind": "services", "rows": rows,
                          "offered": offered}, Path(args.json))
        console(f"[*] wrote {p}")
    return 0


async def cmd_diag(args) -> int:
    from pymobiledevice3.services.diagnostics import DiagnosticsService

    ld = await connect(args.udid)
    results = {}
    try:
        ds = DiagnosticsService(ld)
        await asyncio.wait_for(ds.connect(), timeout=20)
        for label, request in DIAG_REQUESTS:
            try:
                reply = await asyncio.wait_for(ds.service.send_recv_plist(request), timeout=20)
                results[label] = {"request": request, "reply": serialize(reply)}
                keys = list(reply) if isinstance(reply, dict) else type(reply).__name__
                console(f"  {label:<24} {keys}")
            except Exception as exc:  # noqa: BLE001
                results[label] = {"request": request,
                                  "error": f"{type(exc).__name__}: {exc}"}
                console(f"  {label:<24} ERR {type(exc).__name__}")
                try:
                    await ds.close()
                    await asyncio.wait_for(ds.connect(), timeout=20)
                except Exception:  # noqa: BLE001
                    break
        try:
            await ds.close()
        except Exception:  # noqa: BLE001
            pass
    finally:
        await ld.close()
    if args.json:
        p = write_report({"ts": utc_now(), "kind": "diag", "results": results},
                         Path(args.json))
        console(f"[*] wrote {p}")
    return 0


async def send_preboard(ld, label: str, payload: dict) -> dict:
    record = {"label": label, "payload_keys": sorted(payload)}
    started = time.monotonic()
    try:
        svc = await asyncio.wait_for(
            ld.start_lockdown_service("com.apple.preboardservice_v2"), timeout=15)
    except Exception as exc:  # noqa: BLE001
        record["connect"] = f"ERR {type(exc).__name__}: {exc}"[:200]
        record["secs"] = round(time.monotonic() - started, 2)
        return record
    try:
        reply = await asyncio.wait_for(svc.send_recv_plist(payload), timeout=20)
        record["reply"] = serialize(reply)
    except Exception as exc:  # noqa: BLE001
        record["reply"] = f"ERR {type(exc).__name__}: {exc}"[:200]
    finally:
        try:
            await asyncio.wait_for(svc.close(), timeout=3)
        except Exception:  # noqa: BLE001
            pass
    record["secs"] = round(time.monotonic() - started, 2)
    return record


async def cmd_preboard(args) -> int:
    ld = await connect(args.udid)
    cases = [
        ("no-manifest", {"Command": "CreateStashbag"}),
        ("empty-manifest", {"Command": "CreateStashbag", "Manifest": b""}),
        ("plist-empty-dict", {"Command": "CreateStashbag",
                              "Manifest": plistlib.dumps({})}),
    ]
    rows = []
    try:
        for label, payload in cases:
            row = await send_preboard(ld, label, payload)
            rows.append(row)
            console(f"  {label:<20} {row.get('reply')} ({row['secs']}s)")
    finally:
        await ld.close()
    if args.json:
        p = write_report({"ts": utc_now(), "kind": "preboard", "rows": rows},
                         Path(args.json))
        console(f"[*] wrote {p}")
    return 0


async def cmd_syslog(args) -> int:
    from pymobiledevice3.services.syslog import SyslogService

    ld = await connect(args.udid)
    out = Path(args.out or f"syslog-{time.strftime('%Y%m%d-%H%M%S')}.log")
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    deadline = time.monotonic() + args.seconds
    try:
        async with SyslogService(ld) as service:
            console(f"[*] capturing for {args.seconds}s -> {out}")
            with out.open("w", encoding="utf-8", errors="replace") as fh:
                async for line in service.watch():
                    fh.write(str(line) + "\n")
                    count += 1
                    if time.monotonic() >= deadline:
                        break
    finally:
        await ld.close()
    console(f"[*] {count} lines")
    return 0


async def cmd_snapshot(args) -> int:
    from pymobiledevice3.services.diagnostics import DiagnosticsService

    ld = await connect(args.udid)
    report: dict = {"ts": utc_now(), "kind": "snapshot"}
    try:
        report["state"] = await read_state(ld)

        rows = []
        names = PREACTIVATION_SERVICES + APP_RUNTIME_SERVICES
        for name in names:
            rows.append(await probe_service(ld, name))
        report["services"] = rows
        report["offered"] = [r["service"] for r in rows if r["verdict"] == "OK"]
        console(f"[*] services: {len(report['offered'])} offered of {len(rows)}")

        diag: dict = {}
        try:
            ds = DiagnosticsService(ld)
            await asyncio.wait_for(ds.connect(), timeout=20)
            for label, request in DIAG_REQUESTS:
                try:
                    diag[label] = serialize(
                        await asyncio.wait_for(ds.service.send_recv_plist(request), timeout=20))
                except Exception as exc:  # noqa: BLE001
                    diag[label] = f"ERR {type(exc).__name__}: {exc}"
                    try:
                        await ds.close()
                        await asyncio.wait_for(ds.connect(), timeout=20)
                    except Exception:  # noqa: BLE001
                        break
            try:
                await ds.close()
            except Exception:  # noqa: BLE001
                pass
        except Exception as exc:  # noqa: BLE001
            diag["connect"] = f"ERR {type(exc).__name__}: {exc}"
        report["diag"] = diag

        report["preboard"] = []
        for label, payload in (
            ("no-manifest", {"Command": "CreateStashbag"}),
            ("empty-manifest", {"Command": "CreateStashbag", "Manifest": b""}),
        ):
            row = await send_preboard(ld, label, payload)
            report["preboard"].append(row)
            console(f"[*] preboard {label}: {row.get('reply')}")
    finally:
        await ld.close()

    data = report if args.identifiers else redact(report)
    out = Path(args.out or "reports")
    if out.suffix.lower() == ".json":
        p = write_report(data, out)
    else:
        p = write_report(data, out / f"skip27-snapshot-{time.strftime('%Y%m%d-%H%M%S')}.json")
    console(f"[*] wrote {p}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="skip27",
        description="Read-only auditor for the iOS pre-activation service surface.")
    p.add_argument("--udid", default=os.environ.get("DEVICE_UDID"),
                   help="device UDID; defaults to DEVICE_UDID or the first device")
    p.add_argument("--json", help="write the command result as JSON")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("state", help="read activation state and build identity")

    s = sub.add_parser("services", help="probe the lockdown service allow-list")
    s.add_argument("--all", action="store_true",
                   help="also probe app-runtime services that are expected to fail")

    sub.add_parser("diag", help="send read-only diagnostics_relay requests")
    sub.add_parser("preboard", help="send CreateStashbag and record the reply")

    s = sub.add_parser("syslog", help="capture the syslog relay")
    s.add_argument("--seconds", type=int, default=20)
    s.add_argument("--out", help="output log path")

    s = sub.add_parser("snapshot", help="state + services + diag + preboard")
    s.add_argument("--out", default="reports",
                   help="report directory or .json path")
    s.add_argument("--identifiers", action="store_true",
                   help="keep device identifiers in the report (default: redacted)")
    return p


async def async_main(args) -> int:
    return await {
        "state": cmd_state,
        "services": cmd_services,
        "diag": cmd_diag,
        "preboard": cmd_preboard,
        "syslog": cmd_syslog,
        "snapshot": cmd_snapshot,
    }[args.command](args)


def main() -> int:
    args = build_parser().parse_args()
    try:
        return asyncio.run(async_main(args))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001
        console(f"[!] {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
