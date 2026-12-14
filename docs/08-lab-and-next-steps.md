# 08 — Lab, live results, and next steps

This is the record of what was run on the actual iPhone 12, what it returned, and what
can still be tested. It supersedes the earlier "plan" version.

## 1. Lab environment

| Item | Value |
|---|---|
| PC OS | Windows, PowerShell 7 |
| Python | 3.14.7 (main); 3.11.15 available via uv |
| pymobiledevice3 | 11.70.0 (main); 10.8.1 installed in `lab/venv-pmd3-10` |
| Apple Mobile Device Service | Running |
| PC LAN address | `192.0.2.166/24`, gateway `192.0.2.1` |
| Phone LAN address | `192.0.2.108` (DHCP; earlier `192.0.2.181`) |
| Phone LAN MAC | `94:5c:9a:8b:83:03` (hardware address; earlier private MAC `2e:7c:27:…`) |
| Lab packages | scapy 2.8.0, zeroconf 0.154.0, beautifulsoup4 4.15.0 |
| Firewall | `ApplePie` rule exists, TCP 8001 inbound |
| Build tools | No `gcc`, no `go`; not needed for the protocol/AFC tests |

## 2. Device snapshot

From `lockdown info` (full raw snapshot with identifiers: `lab/device-info.json`):

| Field | Value |
|---|---|
| ProductType | `iPhone13,2` (iPhone 12) |
| SoC | A14, `t8101`, ChipID 33025, BoardId 12 |
| iOS | 27.2.1 (build `24B156`) |
| ActivationState | `Unactivated` |
| BrickState | `true` |
| ProductionSOC | `true` |
| FusingStatus | 3 |
| Baseband | `BBInfoAvailable`, version 8.10.01 |
| BasebandActivationTicketVersion | **V2** |
| BasebandKeyHashInformation | `SKeyStatus=0`, `SKeyHash=00…00` |
| SIM | not inserted |
| Region | `KH/A` |
| Find My | `fm-activation-locked=YES`, masked owner `<owner-apple-id>` |
| Erase record | `obliteration` reason `Disembark`, timestamp `1710135062` (2024-03-11) |

`Disembark` is the Find My erase path: the device was erased remotely by the account
holder, which is why it sits at Activation Lock.

## 3. Probe 1 — service surface (layer 1)

`scripts/service_surface.py` reproduced the A16 result exactly:

- First pass: 8 services available (`mobileactivationd`, `afc`, `heartbeat`,
  `diagnostics_relay`, `pcapd`, `syslog_relay`, `crashreportmover`,
  `crashreportcopymobile`). The corrected 2026-12-12 matrix raises this to 13; it adds
  `notification_proxy`, `insecure_notification_proxy`, `os_trace_relay`,
  `mobile_image_mounter`, and `preboardservice_v2` (`docs/12` App. I).
- 12 refused, including `installation_proxy`, `springboardservices`, `mobilegestalt`,
  `afc2`, `mobilebackup2`, `mobilesync`, `file_relay`.
- Working `mobileactivationd` commands: `GetActivationStateRequest`,
  `CreateTunnel1SessionInfoRequest`, `HandleActivationInfoRequest`,
  `HandleActivationInfoWithSessionRequest`, `DeactivateRequest`.
- All 13 "plausible" commands (`GetActivationRandomnessRequest`, `GetTicketRequest`,
  `GetBasebandTicketRequest`, …) return `Received unknown command`.
- Lockdown keys `ActivationRandomness`, `ActivationInfo`, `UCRT`, `ActivationLockStatus`,
  `BasebandTicket`, `BasebandActivationTicket`, `FusingStatus` are missing.
- State unchanged: `Unactivated`.

## 4. Probe 2 — session and randomness (layers 3 → 6)

`scripts/extract_randomness.py`:

```
ActivationRandomness = 175C06D1-30C0-4057-BC67-8352E72C1BF1
innermost error: Invalid IMEI/MEID.
final state: Unactivated
```

Interpretation:

1. `CreateTunnel1SessionInfoRequest` → session blob.
2. POST to `albert.apple.com/deviceservices/drmHandshake` → 200.
3. `CreateTunnel1ActivationInfoRequest` → activation-info; the device hands over the
   per-session `ActivationRandomness`.
4. `deviceActivation` returns the iCloud/activation-lock response, not an activation
   record.
5. One `HandleActivationInfoRequest` with `AccountToken` + `AccountTokenXML` + RSA-2048
   signature + the extracted randomness passes layer 3 and dies at layer 6.

Nothing was written; the device stayed `Unactivated`.

Re-measured on 27.2.1 on 2026-12-07 with `lab/tools/albert_probe.py`, which records each stage:

| Stage | Result |
|---|---|
| 1 `CreateTunnel1SessionInfoRequest` | OK, 46 442 B XML; `CollectionBlob` 33 554 B |
| 2 `POST /drmHandshake` | HTTP 200, 1 352 B; `FDRBlob`, `HandshakeResponseMessage`, `SUInfo`, `serverKP` |
| 3 `CreateTunnel1ActivationInfoRequest` | OK; `FairPlayCertChain`, `RKCertification`, `signActRequest`, randomness present |
| 4 `POST /deviceActivation` | HTTP 200, 43 360 B, `application/x-buddyml`; body starts `<xmlui style="setupAssistant">` |

Stage 2 is a correction to the public 26.3 notes: the DRM session is **not** refused on a locked
device. Apple completes the handshake and signs the activation-info structure, then withholds the
activation record at stage 4 and returns the Setup Assistant document. Evidence:
`lab/snapshots/albert-probe-20261207-112006.json`.

## 5. Probe 3 — AFC surface and write capability

This is the new, device-specific result.

### What is in `/Downloads`

`afc ls /` shows the media partition: `/Downloads`, `/Books`, `/Photos`, `/Music`,
`/DCIM`, `/iTunes_Control`, `/MediaAnalysis`, `/PhotoData`.

`/Downloads` contains:

- `downloads.28.sqlitedb` — `st_size = 4096`
- `downloads.28.sqlitedb-wal` — `st_size = 144232`
- `downloads.28.sqlitedb-shm`
- `com.apple.UserManagedAssets/`
- a set of prior probe files: `r1p_size_1/15/1024/4096/65536.bin`, `afc_test.bin`,
  `afc_final_test.bin`, `afc_probe1.bin`, `afc_probe3.bin`, `afc_probe_bundled.bin`,
  `afc_probe_lib.bin`, `probe_ios27.bin`
- our `afc-probe.txt`

`/Books` contains `MetadataStore`, `Sync`, `Purchases`, and `afc_probe5.bin`.

### What `stat` says

The main DB was born `2026-12-06 12:15:30` and last modified `2026-12-06 18:34:26`.
The WAL was born `2026-12-06 18:34:26` and last modified `2026-12-07 08:22:24`.
The probe files from the prior attempts are **0 bytes**. Our `afc-probe.txt` is also
0 bytes.

The 4 KB main file plus 144 KB WAL is consistent with either the system's own
`downloads.28.sqlitedb` (a standard downloads database name used by `atc`/
`storedownloadd`) or a payload written in WAL mode and never checkpointed. It cannot be
read through AFC to decide. What is certain is that the later probe files are empty.

### The write test

Using pymobiledevice3 11.70.0:

| Operation | Result |
|---|---|
| `set_file_contents` to `/Downloads/afc-a.bin` | `ConnectionTerminatedError: Connection was terminated abruptly` |
| `set_file_contents` to `/Downloads/com.apple.UserManagedAssets/afc-b.bin` | same |
| `set_file_contents` to `/DCIM/afc-c.bin` | same |
| `set_file_contents` to `/Books/afc-d.bin` | same |
| `push` of a 1-byte file to `/Downloads/afc-push.bin` | same |
| `rename` `/Downloads/afc-probe.txt` | `AfcException: RENAME_PATH failed with status 10 (PERM_DENIED)` |
| `rm` `/Downloads/afc-probe.txt` | `PERM_DENIED` |
| `mkdir` `/Downloads/lab-mkdir-probe` | `MAKE_DIR failed with status 10 (PERM_DENIED)` |
| nested `mkdir` `/Downloads/lab-mkdir-probe/a/b` | same |
| `get_file_contents` of the DB or WAL | `AfcException: Failed to read from the file (AFC status UNKNOWN_ERROR)` |

The file is created (0 bytes) and the connection is then closed by the device. This is
a service-level restriction, not a bad path: it happens in `/Downloads`, a user-managed
subdirectory, `/DCIM`, and `/Books`.

The device's own syslog names the policy behind it:

```
AKSAnalytics VIOLATION operation=CreateFile process=com.apple.afcd protectionClass=4 minProtectionClass=3 enforced=0 afu=1 path=/private/var/mobile/Media/Downloads/lab-deny-probe.bin
Evaluating __AFCActivationStateAllowsOperationOnPath(<private>)
Setting error result -1, 0xE800400A  (AppleFileConduit/server.c:2278)
AFCProcessFileRefWrite -> Setting error result -1, 0xE8004002  (afc.c:116)
```

The file is opened/created, then the activation-state path policy denies the operation. This
is not file protection (`protectionClass=4`, `minProtectionClass=3`, `enforced=0`) and not a
client bug. `mkdir` is refused earlier with `PERM_DENIED`. The AFC surface is list/stat plus
empty-file creation; no payload can be deployed.

### What this means for ApplePie / R1nderPest

Their deployment step is an AFC push of a crafted `downloads.28.sqlitedb` to
`/Downloads/`. On this phone, with this client, the push does not write the payload. The
0-byte `r1p_size_*` and `afc_*` files are the residue of those failed pushes. The
existing 4 KB DB may be the system's own file, not a deployed payload. Until a
write-capable AFC path is found, the Books/Downloads vector cannot even be deployed on
27.2.1, independent of whether `bookassetd` would process it.

The ApplePie-era client is pymobiledevice3 **10.8.1** (`requirements.txt`). A side-by-side
install of 10.8.1 is the next test: if it writes real bytes where 11.70.0 fails, we can
deploy a fresh payload and watch the phone fetch it. If it fails the same way, AFC write
is a second independent blocker.

## 6. Probe 4 — syslog during a write (resolved)

The process-filtered capture (`--process mobileactivationd,afc,sandboxd`) isolated the AFC
gate; the exact lines are in section 5. The earlier "inconclusive" run was a filter problem
(`bluetoothd` noise), not a missing signal.

The daemon-side activation rejection was captured the same way:

```
MA: handle_activate: Activation State: Unactivated
MA: Failed to validate activation record with factory certificates.
    NSUnderlyingError=... "Invalid IMEI/MEID."
```

That is layer 4 → layer 6 in `mobileactivationd`'s own words. Syslog echoes the full record
(serial/UDID/token), so the JSONL logs are sensitive.

## 7. What is proven on this phone

- Layers 1–5 are reachable; layer 6 rejects the record with `Invalid IMEI/MEID.`
- The device is at the baseband-ticket wall: V2 ticket, no `SKey` provisioned, no
  ticket source in lockdown or diagnostics.
- AFC creates empty files but refuses content writes, `mkdir`, and metadata changes in the
  media partition. The device's syslog names the gate:
  `__AFCActivationStateAllowsOperationOnPath` → `0xE800400A` → `0xE8004002`.
- The prior deployment attempts left 0-byte files.
- No Apple-bound DNS/TLS was seen from the phone during an activation probe: 21 packets,
  only an mDNS `_dosvc._tcp.local` query. The PC is the Albert client; the phone's activation
  path is USB.
- Wi-Fi lockdown on TCP 62078 accepts the connection, then terminates it without a pairing
  record; USB is the working transport.
- No tool in the collection can remove Activation Lock on A14 / 27.2.1. The device-side
  tools are dead at the entry point; the account-side tools need the owner's
  credentials.

## 8. What not to run

| Tool | Why not |
|---|---|
| ApplePie full pipeline | AFC writes fail; it would reboot three times and change nothing |
| R1nderPest | Same vector, plus a dead third-party VPS |
| tr4mpass Path A | checkm8 cannot target A14; `exploit_init` rejects the chip |
| tr4mpass Path B | Identity write is a TODO; `PWND:[checkm8]` is not read by the activation stack; record cannot pass layer 6; DFU/recovery risk |
| iCloud-bypass-via-USB | checkra1n is A11 and below; no SSH |
| iActivator | Needs the owner's Apple ID; will return the lock state |
| appleservices | Account-side; needs the owner's password and 2FA |

## 9. Optional next probes (documentation only)

These do not produce a ticket and do not remove the lock. They only complete the map:

- [done] pymobiledevice3 10.8.1 AFC write test: same failure as 11.70.0
  (`failed to write last chunk: 1: None`).
- [done] Syslog with a process filter: captured the layer-6 daemon line and the AFC gate.
- [done] Wi-Fi lockdown test: 62078 accepts TCP; the session terminates without a pairing record.
- [done] `mobileactivationd` command sweep: 7 valid commands; a parser corpus of 88 tunnel1
  mutations and 33 record shapes produced no fault.
- [done] AFC 45-case opcode matrix: 0-byte create and `SET_FILE_TIME` only; every content write
  denied.
- [done] Lockdown flag flip: accepted, readback unchanged, services still refused.
- [done] `diagnostics_relay` action enumeration: only `All`, `MobileGestalt`
  (deprecated), and `IORegistry` answer; `Battery`, `Power`, `DiagnosticInformation`,
  `NVRAM` are `UnknownRequest`. No ticket/IMEI/activation key in 1.36 MB of response.
  `heartbeat` is Marco/Polo only. Evidence: `lab/snapshots/service-surface-20261207-213025.json`.
- [done] `options_matrix_probe.py` rerun after reconnect: 18 cases, all `Invalid IMEI/MEID.`
  Evidence: `lab/snapshots/options-matrix-20261207-211202.json`.
- [done] RSD userspace tunnel sweep (2026-12-10): 62 services, 18 allowed; `*.shim.remote`
  aliases inherit `ServiceProhibited`; the open daemons serve one command per connection and
  add no primitive. Evidence: `lab/snapshots/rsd-sweep-20261210-215228.json`,
  `lab/snapshots/rsd-daemon-probe-20261210-220402.json`.
- [done] Setup prefs (2026-12-10): `SetupDone=False`, `SetValue` → `SetProhibited`, capitalised
  alias write goes nowhere, setup-done notifications have no effect (control notification
  fires). Evidence: `lab/snapshots/setup-*-20261210-22*.json`.
- [done] Live UI capture (2026-12-10): "iPhone Locked To Owner" is a CoverSheet pane
  (`findmydeviced` loads `FM_ACTIVATION_LOCK_ENABLED_IPHONE_TEXT`); CC is refused with
  `lockscreen suppresses CC`, NC with `system gestures aren't allowed`; the only working
  gesture dismisses back into Setup. No crash lines in 150 s. Evidence:
  `lab/logs/syslog-20261210-223129.jsonl`, `docs/12` App. G.
- [done] Hello-plane service verdicts (2026-12-10): `mobilebackup`, `mobilebackup2`,
  `house_arrest`, `installation_proxy`, `springboardservices`, `MCInstall`, `misagent`,
  `mobilesync` all `InvalidService`. This kills iOS-Activate-master at the transport.
  Evidence: `lab/snapshots/ld-services-20261210-224050.json`, `docs/12` App. H.
- [done] Legacy repo triage (2026-12-10): iCloud-bypass-via-USB (checkra1n/SSH, A14
  unreachable) and Legacy-iOS-Kit (A7–A13 matrix, A5/A6 records). Neither applies.
- [done] Corrected StartService matrix (2026-12-12): 52 names + 14-name second pass; 13
  offered on the USB hello session, including `preboardservice_v2`,
  `insecure_notification_proxy`, `os_trace_relay`, `mobile_image_mounter`. The
  `com.apple.mobile.preboard*` and `com.apple.mobile.crashreport*` spellings are
  `InvalidService`. Evidence: `lab/snapshots/ld-startservice-matrix-20261212-100430.json`,
  `lab/snapshots/ld-startservice-extra-20261212-100459.json`.
- [done] Preboard `CreateStashbag` (2026-12-12): recognized; `{Skip: True, Version: 2}`
  for every manifest shape (empty, binary, `ManifestVersion:1`, malformed), ~10 s per
  manifest-bearing request in the corpus; old commands return `{Error: True}` immediately. Nine-case corpus produced no
  crash (7,140 syslog lines). Falsifies `ios-26-activation-research` #23. Evidence:
  `lab/snapshots/preboard-create-usb-20261212-100338.json`,
  `lab/snapshots/preboard-corpus-20261212-100837.json`.
- [done] `insecure_notification_proxy` (2026-12-12): offered; six registrations accepted,
  two setup-done posts, zero relays, state unchanged. Evidence:
  `lab/snapshots/insecure-notify-20261212-100626.json`.
- [done] Six-repo triage (2026-12-12): hotd0g (post-activation sandbox escape, no caller
  pre-activation), icloud-bypass-server, record11, appbug, iDeviceActivator,
  ios-26-activation-research. All dead or account-side; `docs/12` App. I.

No new primitive, crash, or parser bug emerged from any of the above; do not re-run them.

## 10. The only routes that end with a usable phone

1. **The Apple ID holder removes the device from Find My** (iCloud.com → Devices →
   Remove from Account), then the phone is erased and activated normally.
2. **Proof of purchase → Apple Support → Activation Lock removal.** Needed: the original
   receipt/invoice showing the serial or IMEI, the box, and carrier proof if applicable.
3. **Second-hand seller** must remove it remotely; otherwise return/dispute.

Everything sold as an "A14 / iOS 27 server unlock" is a scam, an unlawful GSX insider,
or a tool that cannot finish layer 6.

## 11. Lab hygiene

- `lab/device-info.json` contains the UDID, serial, IMEI/MEID, and account mask. Do not
  share it.
- Do not pay for "server unlock" services; they cannot produce the Apple-signed baseband
  ticket.
- Keep the proof of purchase; it is the only route that reliably removes Activation Lock
  on this hardware.
- The phone will stay at the hello screen until the lock is removed. Rebooting it or
  writing to the media partition does not change that.

## 12. Step 2 — reusable lab and network evidence

The second pass replaced ad-hoc commands with a toolkit under `lab/tools`; the full manual is
`lab/README.md`. Every tool was smoke-tested against this phone before being trusted.

| Tool | What it answers |
|---|---|
| `net_recon.py` | ARP/mDNS/port discovery; finds the phone after DHCP moves it |
| `http_payload_server.py` | logs every device request (IP, path, headers, body hash) on port 8001 |
| `syslog_capture.py` | filtered syslog; `--trigger` runs a probe mid-capture |
| `pcap_device.py` | on-device `pcapd` capture; `--trigger` runs a probe mid-capture |
| `afc_tool.py` | one AFC operation per run, with the device's explicit status |
| `lockdown_snapshot.py` | full lockdown dictionary and activation fields |
| `activation_probe.py` | runs the notes' scripts with live UDID/serial/IMEI |
| `arp_mitm.py` | optional ARP MITM with restore; `--dry-run` validates the path |
| `pcap_lan.ps1` | PC-side LAN capture via `tshark` |
| `pcap_summary.ps1` | DNS/HTTP/TLS/conversation summary for a capture |
| `advisory_intel.py` | NVD + CISA KEV + GitHub Advisory API + Apple advisories, with a device verdict |

Measured results:

- **pcapd path proven.** A capture during `ping` recorded 24 packets, including all six ICMP
  request/reply pairs in both directions. The capture is not a stub.
- **LAN capture works.** 16 packets; after adding `icmp` to the default display filter, the
  same ping is visible on the PC side.
- **Activation capture.** During `extract_randomness.py`, the phone sent 21 packets and made
  no DNS or TLS connection to Apple; the only query was mDNS `_dosvc._tcp.local`. The PC is
  the Albert client; the phone's activation path is USB.
- **Wi-Fi lockdown.** TCP 62078 accepts the connection, but `create_using_tcp` ends in
  `ConnectionTerminatedError` without a pairing record. USB remains the transport.
- **ARP dry run.** The tool resolves the interface, our MAC, the target MAC
  (`94:5c:9a:8b:83:03`), and the gateway (`192.0.2.1`, `d8:d8:66:4f:55:00`). Forwarding is
  disabled and the shell is not elevated, so no poisoning was attempted; the dry run is the
  safe validation of the path.
- **AFC gate.** Content writes, `mkdir`, `rename`, and `rm` are denied; the syslog gate is in
  section 5.

The phone's LAN address is DHCP-assigned. It was `192.0.2.181` with a private Wi-Fi MAC,
then `192.0.2.108` with the hardware MAC. Rediscover it with `net_recon.py`; do not hardcode
the address.

### Advisory pipeline

`advisory_intel.py` was added and run against 11 CVEs: the two 2026 KEV bugs outside the
27.2.1 list, plus the nine fixed in 27.2.1. All 11 are fixed on this build; `CVE-2026-111497`
(Brotli, CVSS 9.2, KEV) is fixed by 27.2.1 specifically. The tool merges NVD, CISA KEV,
GitHub's Advisory API, and Apple's own advisory page, then compares the fix versions with the
device's 27.2.1. Full analysis: [09-ios27-advisory-landscape.md](09-ios27-advisory-landscape.md).

This does not change the device-side assessment. The 2026 CVEs are userland/daemon bugs; none
produces an activation record or a baseband ticket. The phone being fully patched means the
"new exploit" route is closed as well, not opened.
