# 12 — iOS 27.2.1 activation chain plan

**Device:** iPhone 12 (`iPhone13,2`), A14 `t8101`, iOS 27.2.1 (`24B156`), `Unactivated`,
`BrickState=true`, Find My Activation Lock, baseband ticket `V2`, `SKeyStatus=0`.
**Date:** 2026-12-07. **Scope:** technical routes from the hello screen to SpringBoard, and the
evidence that decides each one.

This document is the plan the rest of the lab feeds. It is not a wish list: every gate below was
measured on this phone, and every candidate chain is scored by the primitive it still needs.

---

## 0. Evidence standard — two-step verification, zero trust

Two rules govern every claim in this document.

**Two-step verification.** A finding counts only when two independent channels agree:

| Finding | Channel 1 (host) | Channel 2 (device) |
|---|---|---|
| Activation state | `GetActivationStateRequest` over lockdown | `ActivationState` key / syslog `getActivationStateWithCompletionBlock` |
| AFC write denial | AFC status `1` / `ConnectionTerminatedError` | syslog `__AFCActivationStateAllowsOperationOnPath`, `0xE800400A` |
| Daemon survives a probe | next command answers | syslog has no `SIGSEGV`/`SIGBUS`/restart line |
| Online activation flow | `albert.apple.com` HTTP status/body | daemon's own `ActivationInfoXML` for the same session |
| Command exists | plist response without `Received unknown command` | daemon log line for the command |

**Zero trust.** READMEs, GitHub activity, "supported device" tables, vendor success messages, and
support-page claims are treated as hypotheses. A hypothesis enters this plan only after a live
measurement or a source line in this workspace. Two examples of why:

- R1nderPest's client prints *"Activate your device as usual."* after its last write. The write is
  denied on 27.2.1; the message is unconditional.
- tr4mpass's table lists A12+ as supported. Path B aborts at step 2 of 10 by construction
  (`path_b.c:109-110` sets `dev->usb=NULL`; `path_b_identity.c:336-339` rejects NULL).

Labels used below: **[M]** measured on this device, **[S]** source line in this workspace,
**[D]** derived from [M]/[S], **[U]** unknown / not measurable here.

---

## 1. The activation stack, layer by layer

The six layers are the ones in `ios-activation-protocol-notes`. Each layer has an enforcing
component, an input it accepts, and a state this phone is actually in.

```
 host / USB
    │
    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ L1  lockdown service surface        lockdownd                              │
│     13 services while Unactivated: the 8 core ones here plus preboard,     │
│     notification_proxy, os_trace_relay, mobile_image_mounter, and          │
│     insecure_notification_proxy. Activation-adjacent services refused      │
│     (installation_proxy, springboardservices, mobilegestalt, …).           │
├─────────────────────────────────────────────────────────────────────────────┤
│ L2  request options                 mobileactivationd                      │
│     Options{SkipCertValidation, UseEnhancedValidation} is parsed but does  │
│     not change the outcome on 27.2.1.                                      │
├─────────────────────────────────────────────────────────────────────────────┤
│ L3  ActivationRandomness            mobileactivationd                      │
│     Per-session UUID, single-shot. Obtained by the tunnel1 session flow.   │
│     Randomness present in the device's own ActivationInfoXML.              │
├─────────────────────────────────────────────────────────────────────────────┤
│ L4  certificate chain               trustd / Security                      │
│     RSA-2048 PKCS#1 v1.5 SHA-256. With UseEnhancedValidation=False a        │
│     self-signed cert reaches the next layer; this layer is open.           │
├─────────────────────────────────────────────────────────────────────────────┤
│ L5  record structure                mobileactivationd                      │
│     AccountToken (binary plist) + AccountTokenXML (XML plist), identical   │
│     content, RSA signature over the binary form, DeviceCertificate,        │
│     SerialNumber, UniqueDeviceID, LDActivationVersion=2.                  │
├─────────────────────────────────────────────────────────────────────────────┤
│ L6  baseband identity + ticket      mobileactivationd + CommCenter/SEP     │
│     Apple-signed V2 activation ticket bound to IMEI/MEID.                 │
│     This phone: TicketVersion=V2, SKeyStatus=0, SKeyHash=00…00.            │
└─────────────────────────────────────────────────────────────────────────────┘
    │
    ▼
 lockdownd reports Activated → SpringBoard/Setup Assistant hand-over
```

### 1.1 What each layer costs an attacker

| Layer | Gate | Measured state on this phone | What clears it |
|---|---|---|---|
| L1 | service allow-list | 13 services, no activation-changing write, no code execution [M] | an activated state, or a daemon bug in one of the 13 |
| L2 | options parsing | no effect [M] | nothing; it is not the gate |
| L3 | per-session UUID | obtainable, single-shot [M] | the device's own tunnel1 session |
| L4 | RSA-2048 chain | bypassable with `UseEnhancedValidation=False` [S] | any RSA-2048 key |
| L5 | record shape | reproduced [S] | the documented structure |
| L6 | Apple V2 ticket + IMEI binding | **`Invalid IMEI/MEID.`** [M] | Apple's signature, or a baseband/SEP/daemon compromise |

The consolidated ladder, measured end to end:

```
no Value / wrong type            → "Request missing required key: Value"
Value dict, no ActivationInfo    → Code=-2 "Failed to activate device."
ActivationInfo, no token         → Code=-1 "Invalid activation nonce."
token + XML + signature          → Code=-2 "Failed to validate activation record with factory certificates."
+ correct randomness/structure   → Code=-1 "Invalid IMEI/MEID."      ← L6, the wall
```

### 1.2 The last mile is not the record

Even a record that passes L6 must still be *committed*:

1. `mobileactivationd` writes the activation state and record.
2. `lockdownd` re-reads the state and unlocks the full service set.
3. `CommCenter`/baseband accepts the V2 ticket and attaches.
4. SpringBoard leaves Setup Assistant.

A runtime patch of `mobileactivationd` can fake (1) and (2). It cannot make (3) true, and it does
not survive reboot without a bootchain exploit — the daemon binary and the state file are re-read
on every boot. This is why any daemon-RCE chain on A14 is at best a **tethered, session-scoped**
home screen, not a durable unlock.

### 1.3 The daemon contains a local shortcut, gated by one Boolean

`mobileactivationd` does not have to satisfy L6 to declare the device activated. A pulled
**tvOS 27.2** binary shows a native "hactivation" branch
(`Research/Firmware/tvos_27_setup_input.md` in the vphone-cli tree):

```
-[DeviceType should_hactivate]   0x100017a14   original Boolean field
_use_hactivation                 0x10001800c   calls it on the shared DeviceType
_dealwith_activation             0x10001ed48
  true  → "Hactivation is enabled, short circuiting activation state to Activated."
          DataArk: ActivationState=Activated, BrickState=false, ActivationExpired=false
          return before activation-record validation
  false → record validation (the measured Code=-1/-2 ladder)
```

A true Boolean therefore writes `Activated` into DataArk and skips L6 entirely. On a retail
iPhone the getter is `false`; vphone-cli flips it by rewriting the getter to `mov x0, #1; ret`
in an offline rootfs image (Chain H). The branch is confirmed in the 27.x tvOS daemon and
exercised by vphone on iOS 27.0.1; the 27.2.1 iOS binary itself has not been pulled, because the
device is offline and the IPSW is a multi-gigabyte download.

This reframes the wall. A daemon compromise does not need to forge a record or defeat the
factory-certificate check: it needs to set one field, or patch one getter. The activation logic
is already in the binary. What is missing is a write primitive - which is exactly what the AFC
matrix and the parser corpus failed to provide.

---

## 2. Reachable attack surface while Unactivated

Only these thirteen services answer. Everything else is refused by `lockdownd`'s activation policy.

| Service | Primitives measured | Can it move activation? |
|---|---|---|
| `com.apple.mobileactivationd` | state read; tunnel1 session; activation-info generation; `HandleActivationInfo(Request/WithSession)` | **It is the enforcer.** Only a bug here changes the outcome. |
| `com.apple.afc` (Media root) | list, stat, create 0-byte file, set mtime | No content write (`0xE800400A`); no mkdir/rename/link/delete. |
| `com.apple.crashreportcopymobile` | same AFC opcode set, CrashReporter root | Same gate, same result. |
| `com.apple.diagnostics_relay` | plist queries, reboot | Read/reboot only; no ticket source. |
| `com.apple.pcapd` | packet capture stream | Observability only. |
| `com.apple.syslog_relay` | log stream | Observability only. |
| `com.apple.crashreportmover` | flush ping | No path control. |
| `com.apple.heartbeat` | liveness | None. |
| `com.apple.preboardservice_v2` | `CreateStashbag` (the one recognized command) | `{Skip: True, Version: 2}` for every manifest; no stashbag (App. I). |
| `com.apple.mobile.notification_proxy` | Darwin notification post/observe | Post channel works; no activation/setup state change (App. F). |
| `com.apple.mobile.insecure_notification_proxy` | same protocol, insecure variant | Six registrations, two posts, zero relays; no state change (App. I). |
| `com.apple.os_trace_relay` | `StartService` OK; stream protocol not exercised | No evidence of an activation writer; trace stream. |
| `com.apple.mobile.mobile_image_mounter` | `CopyDevices`, nonce, personalization IDs, `LookupImage` | No image mounted; `MountImage` needs an Apple IM4M and was not attempted (App. E). |

### 2.1 AFC is closed at the logic level, not the path level

Today's opcode matrix (`lab/tools/afc_gate_probe.py`, 34/45 cases recorded as expected outcome,
evidence `lab/snapshots/afc-gate-20261207-185315.json`):

| Operation | Opcode | Result on `com.apple.afc` | Result on `crashreportcopymobile` |
|---|---|---|---|
| create file | `FILE_OPEN w` | OK (0-byte) | OK (0-byte) |
| write at handle | `FILE_WRITE` | status `1`, connection killed | status `1`, connection killed |
| write via `r+` | `FILE_WRITE` | `1` | `1` |
| positional write | `FILE_WRITE_OFFSET` | `1` | `1` |
| ftruncate | `FILE_SET_SIZE` | `1` | `1` |
| path truncate | `TRUNCATE` | `10` PERM_DENIED | `10` |
| symlink / hardlink | `MAKE_LINK` | `15` OP_NOT_SUPPORTED | `15` |
| rename | `RENAME_PATH` | `10` | `10` |
| mkdir | `MAKE_DIR` | `10` | `10` |
| set mtime | `SET_FILE_TIME` | **`0` OK** | **`0` OK** |
| legacy write | `WRITE_FILE` / `WRITE_PART` | `15` unsupported | `15` |
| atomic write | `WRITE_FILE_ATOM` | `15` unsupported | `15` |
| escape root | `GET_FILE_INFO /Downloads/..` (afc) / `/..` (crash) | OK (Media root) | `7` INVALID_ARG |
| escape one more level | `/Downloads/../..` | `7` INVALID_ARG | `7` |
| legacy read | `READ_FILE` | `6` unknown packet type | — |

Conclusions [M]:

- The gate is **operation-specific**, not path-specific: metadata writes succeed, content writes
  fail on both AFC servers, on every opcode that reaches the filesystem.
- There is no second write path: the legacy and atomic opcodes are compiled out.
- `..` normalization stops at the AFC root; the Media server can see `/var/mobile/Media` only.
- Zero-byte files cannot be removed through AFC (`RM` → `PERM_DENIED`); they are inert residue.

This independently kills the deployment step of ApplePie and R1nderPest, before their payloads
matter.

### 2.2 The only host-controlled parser reachable pre-activation

`CreateTunnel1ActivationInfoRequest` ingests a plist that the *host* supplies:

```
{FDRBlob, HandshakeResponseMessage, SUInfo, serverKP}
```

This is the one place where pre-activation data crosses from host to a parsing daemon. Today's
corpus (`lab/tools/ma_parser_probe.py`, evidence `lab/snapshots/ma-parser-20261207-185846.json`):

- 88 cases: outer truncation at 12 lengths, header bit-flips, 1 KB prefix/suffix, per-field
  truncation, type confusion (data→string/int/dict/array), length-field corruption
  (`0xFFFFFFFF`, `0x7FFFFFFF`), key drop and rename.
- 36 cases still produced a valid `Value` dict — the daemon ignores fields it does not need.
- 52 cases returned the generic `Failed to retrieve activation info` error.
- **Zero connection kills, zero daemon restarts, zero crash lines in syslog.** The daemon answered
  `GetActivationStateRequest` after every failure; final state `Unactivated`.

`HandleActivationInfoRequest` type contract [M]:

| Value | Result |
|---|---|
| absent | `Request missing required key: Value` |
| string / bytes | same, type mismatch reported as missing |
| `{}` | `Code=-2 Failed to activate device` |
| `{ActivationInfo: …}` | `Code=-1 Invalid activation nonce` (nonce checked before record) |
| deep plist 64 | `Code=-1 Invalid activation nonce` |
| deep plist 256 | `Failed to receive request from host: 0x00000001` (framing rejects it) |

`HandleActivationInfoWithSessionRequest` requires `Value` to be **raw Data**, not a dict: a dict
reports "missing required key", 16 random bytes reach `Failed to extract activation record`
(`NSCocoaErrorDomain 3840`, XML parse failure).

**Interpretation [D]:** the daemon's outer parser is hardened (CFPropertyList + bounded framing).
The interesting code is behind it — the FairPlay/DER handling of `HandshakeResponseMessage` and the
record validator — and it was not reachable with this corpus because the outer shape is validated
first. A serious attempt would need either a known bug in those parsers or a much larger,
coverage-guided campaign against a daemon we cannot instrument.

The last two reachable services were enumerated on 2026-12-07 21:30
(`lab/tools/service_surface_probe.py`, evidence
`lab/snapshots/service-surface-20261207-213025.json`). `diagnostics_relay` answers only `All`
(GasGauge, HDMI, NAND and WiFi; NAND/WiFi deprecated), `MobileGestalt` (deprecated on this iOS),
and `IORegistry` (the driver tree, no ticket/IMEI/activation keys); `Battery`, `Power`,
`DiagnosticInformation`, `NVRAM`, and unknown names return `UnknownRequest`. `heartbeat` is
Marco/Polo only. A case-insensitive scan of the 1.36 MB evidence file for
`ticket|SKey|IMEI|ActivationRecord|hactivat` found one hit: the request's own
`BasebandSkeyId` key name. There is no second host-controlled parser and no ticket source behind
these services.

### 2.3 The cheapest "skip" — flip lockdownd's flags — measured, does not work

If L6 could be skipped by editing the host-visible activation flag, this would be the whole
bypass. Test (`lab/tools/lockdown_skip_probe.py`, evidence
`lab/snapshots/lockdown-skip-20261207-192931.json`):

| Step | Result |
|---|---|
| baseline `installation_proxy` / `springboardservices` / `mobilegestalt` | refused (`InvalidServiceError`) |
| `SetValue ActivationState=Activated` | accepted (no error) |
| immediate readback | **`Unactivated`** |
| `SetValue BrickState=False` | accepted |
| immediate readback | **`True`** |
| services after the flip | still refused, all three |
| restore to `Unactivated` / `True` | readback matches |

`lockdownd` accepts the write but does not trust it: the authoritative state is re-derived from
`mobileactivationd`, and the service allow-list is evaluated against that, not against the stored
key. `ActivationStateAcknowledged` is the one key that does persist (it is the post-activation
acknowledgement flag), but with it set to `True` the three services are still refused — it unlocks
nothing.

The same flag was then tested against the AFC content-write gate, because ApplePie/R1nderPest need
that primitive, not the three services. With `ActivationStateAcknowledged=true` persisted, a fresh
`com.apple.afc` `FILE_OPEN w` still produced only a 0-byte file; `WRITE` returned status `1` and
killed the connection. Evidence: `lab/snapshots/ack-flag-afc-20261207-211827.json`. The gate is
keyed to the daemon's authoritative state, so the acknowledged flag does not unlock the write
path either.

A 60-name hidden-command sweep (including `HactivateRequest`, `SetHactivationRequest`,
`SetDeviceTypeRequest`, `UnbrickRequest`, `ClearActivationLockRequest`, `SetActivationState`,
`SetBrickState`, and the ticket/record/session variants) returned `Received unknown command` for
every name, and an 18-case `Options` matrix plus 15 hactivation-themed `Options` keys all returned
the same `Invalid IMEI/MEID.` There is no host-side switch left to test.

This closes the last *local, non-code-exec* skip. What remains is the enforcer itself (§4, Chain A)
or the UI layer (which needs a `mobile`/root file write).

### 2.4 The 2026 exploit news does not cross the activation boundary

The PDF/CoreGraphics and spyware items circulating for iOS 27 were checked against NVD/MITRE,
Apple's fix versions, `api.ipsw.me`, and the live phone (Addendum 6). The phone is on
`27.2.1 (24B156)`, the only signed build; `27.2 (24B119)` and `27.0.1 (24A446)` are unsigned.

- CVE-2026-86950 (CoreGraphics): fixed 18.7.11 / 26.7.1; Apple says exploited on versions
  *before* iOS 27. iOS 27 never carried it.
- CVE-2026-112611 (PDF ShadingType 5): fixed in 27.2; the SKVLENT PoC is tested on 27.0.1 and
  reports "OOB write; no code execution." It runs as JavaScript inside JSBench, an installed app.
- CVE-2026-112705 (AVEVideoEncoder): fixed in 27.2; the PoC is a deterministic panic, not a
  controlled kernel write.
- CVE-2026-111497 (Brotli): a Google library CVE, not an Apple one; the iOS line in the repo is a
  native harness with an MTE crash, not a chain.
- Calif's Lockdown Mode demo (MacRumors 2026-11-03): iPhone 18 Pro, user-accepted AirDrop PDF,
  persisted across a 27.2 install, installability on 27.2 unknown, no details or tool.
- UltraMob: App Store app plus Pro code, sandbox escape fixed August 2026 (26.6.2); 27.2.1 is
  protected.

All of these need an activated device with an app runtime, an unlocked UI, or an App Store
install. None is reachable from the hello screen, and none writes DataArk or the SSV rootfs. The
public PDF PoCs stop at 27.0.1, which is unsigned. The only pre-activation content surface still
unmeasured is a Setup Assistant captive-portal web sheet, if one exists on 27.2.1; this host has
no Wi-Fi adapter, so testing it needs an external AP.

---

## 3. Repo-by-repo architecture and what each one actually attacks

| Repo | Entry point | What it writes | Layer attacked | Status on 27.2.1 | Deciding evidence |
|---|---|---|---|---|---|
| **ApplePie** | AFC write of `downloads.28.sqlitedb` → `itunesstored`/`bookassetd` | SQLite + plist + EPUB landing in MobileGestalt cache | L1/L2 (configuration), not L6 | **DEAD** — AFC content write denied; vector also fixed by 26.3 | `docs/01`, `docs/11`, AFC matrix above |
| **R1nderPest** | Same chain, remote payload server + Qt GUI | Same | L1/L2 | **DEAD twice** — no 27.2.1 profile (HTTP 500); AFC write denied; endpoint has no activation fields | `docs/02`, `docs/10`, `docs/11` |
| **tr4mpass** | Path A: checkm8 DFU; Path B: offline handshake | BootROM patch (A5–A11) / fake record | L6 (claims) | **DEAD/SCAFFOLD** — Path A cannot target A14; Path B aborts at step 2/10; step 6 needs a patched daemon | `docs/03`, `docs/10` |
| **iActivator** | Apple's own activation servers + Setup automation | Legitimate record | L6 legitimately | **ACCOUNT** — works only with the owner's Apple ID or an unlocked device | `docs/04` |
| **appleservices** | Apple ID SRP/2FA/APS | Account session | none (account side) | **ACCOUNT** — not a device tool | `docs/06` |
| **ios-activation-protocol-notes** | Live probes | nothing | measurement | **RESEARCH** — the six-layer map used here | `docs/07` |
| **AirLift** | AirTraffic sandbox escape, iOS 27.0 | one new file in a container | post-activation userland | **NOT REACHABLE** — needs macOS private frameworks and a set-up device | `poc/airlift-main/README` |
| **worse_query** | App/App Group path traversal | files inside an app container | post-activation userland | **NOT REACHABLE** — no app installed; explicitly not a jailbreak | `poc/worse_query` |
| **CVE-2026-111497 PoC** | Brotli OOB write in a browser/app context | code exec in the app | post-activation userland | **PATCHED** on 27.2.1 (27.3 beta 1 vulnerable) | `docs/09`, advisory report |
| **vphone-cli / vphone-windows** | QEMU/TCG iOS 27.0.1 image + offline CFW patch | emulated userland; patched `mobileactivationd` | testbed only | **CONTROL EXPERIMENT** — hacktivates by rewriting `should_hactivate` in an offline rootfs; no SEP, baseband, Apple ID, or ticket | §1.3, Chain H |
| **iOS-Activate-master** | 2011 Spirit-derived MobileBackup restore of a canned `com.apple.purplebuddy.plist` (`SetupDone=true`) | prefs file into `HomeDomain` | L0/L1 (Setup prefs only) | **DEAD** — `com.apple.mobilebackup` / `mobilebackup2` return `InvalidService` on the hello session; the prefs flag is not the gate (App. F); ticket wall untouched | `lab/snapshots/ld-services-20261210-224050.json`, App. H |
| **iCloud-bypass-via-USB** | checkra1n jailbreak → SSH over usbmux port 44 (root/alpine) → `mv Setup.app` + `uicache` | deletes `/Applications/Setup.app` | pre-activation Setup removal | **NOT REACHABLE** — checkra1n has no A14 support (checkm8 is A5–A11); the hello session serves no SSH; a sealed-rootfs deletion is out of scope for this lab | `bypass.py:134`, `README.MD:11`, App. H |
| **Legacy-iOS-Kit** | restore/SSH-ramdisk toolkit; `--activation-records`, `ideviceactivation` | SHSH/ticket stitching or Apple activation | boot/record (A7–A13) | **NOT APPLICABLE** — device matrix stops at A13; activation-records path is gated to ≤32-bit; "Attempt Activation" is Apple's server path | `README.md:10`, `restore.sh:1886,8940`, App. H |

### 3.1 What the two "active" repos really are

- **R1nderPest** is a *configuration-cache* attack: the endpoint contains 78 `CacheExtra` entries
  (model, board, SoC, region, build, display, GPU, capabilities), a fixed donor `CacheUUID`, and
  6,210 opaque bytes. It contains **no** `ActivationState`, ticket, `FairPlayKeyData`, `RKCData`,
  or `SepNonce` [S/M]. Even if every write landed, it changes what the device *reports about
  itself*, not whether the baseband is activated.
- **tr4mpass** is two projects in one tree. Path A is a real checkm8 pipeline for A5–A11. Path B
  is a scaffold whose "offline handshake" (`session.c:194` → `build_offline_handshake()`) is
  documented in its own source as requiring a *patched* `mobileactivationd` that skips FDR and
  crypto validation (`session.c:16-18, 82, 101`). On a stock device it cannot succeed; the step-2
  abort means it does not even reach that call.

Neither repository contains an L6 attack. GitHub activity is not a vulnerability.

---

## 4. Candidate chains

Each chain is stated as: **precondition → primitive → commit → persistence**. A chain is only
"live" if every edge has a measured or source-backed mechanism. Probability is engineering
judgement, not a measurement.

### Chain A — daemon parser RCE → patch validation in memory

```
host controls drmHandshake response
  → memory-corruption bug in mobileactivationd's FairPlay/record parser
  → code exec in the daemon (platform, likely root)
  → skip record validation / return Activated to lockdownd
  → SpringBoard leaves Setup Assistant
  → [no persistence without bootchain exploit]
```

| Edge | Status |
|---|---|
| Host controls the blob | **YES** [M] — `CreateTunnel1ActivationInfoRequest` takes it |
| Parser bug exists on 27.2.1 | **UNKNOWN** — 88-case corpus produced no fault [M] |
| Code exec under PAC/ASLR | **UNKNOWN** — would need a full userland chain |
| Daemon can fake activation | **YES, source-backed** [S] — `_dealwith_activation` writes DataArk `Activated` and returns before record validation when `-[DeviceType should_hactivate]` is true (§1.3) |
| Survives reboot | **NO** — daemon and state re-read each boot |
| Baseband attach | **NO** — CommCenter still lacks the V2 ticket |

**Verdict:** the only local route with the right *shape*, and the weakest on evidence. It needs a
0-day in a hardened daemon, reachable only over USB, with no instrumentation, and even success is
tethered and leaves the baseband unprovisioned. Keep it as a research target, not a plan. Note
what the prize is: §1.3 shows that a true `should_hactivate` makes the daemon write `Activated`
itself, so code exec does not need to forge a record - it needs to flip one Boolean.

### Chain B — forge the activation record

```
obtain Apple factory-CA signing key (or a signing oracle)
  → mint record + V2 ticket for this IMEI/ECID
  → HandleActivationInfoWithSessionRequest
  → commit
```

**Verdict:** cryptographically blocked. L4 is open, L5 is known, L6 is an Apple signature over the
baseband identity. No local key, no oracle, no leaked factory material in any workspace repo. The
`UseEnhancedValidation=False` path skips the certificate chain but not the IMEI/ticket check [S].
Probability without Apple: ~0.

### Chain C — baseband / SEP compromise

```
baseband exploit or SEP exploit
  → provision SKey / accept a self-made ticket
  → L6 clears
```

**Verdict:** no public A14 baseband or SEP exploit on 27.x. This is the layer the device is
designed to protect with fuses; `SKeyStatus=0` and an all-zero `SKeyHash` show no ticket material
exists before activation [M]. A compromise here is nation-state-grade work, not a lab step.

### Chain D — bootchain compromise

```
A14 BootROM or iBoot/SEP exploit
  → disable signature checks / patch mobileactivationd on disk
  → persistent hacktivation
```

**Verdict:** checkm8 ends at A11. No public A14 BootROM exploit. This is the only chain that would
give a *durable* result, which is exactly why it does not exist publicly for this SoC.

### Chain E — configuration cache (ApplePie / R1nderPest)

```
AFC content write
  → downloads.28.sqlitedb → itunesstored → BLDatabaseManager → EPUB unpack
  → MobileGestalt cache replaced
  → ??? activation
```

**Verdict:** dead at the first edge (AFC content write denied [M]), and the endpoint contains no
activation state [S/M]. Even a landed payload does not touch L6. Two independent failures.

### Chain F — post-activation userland exploits

AirLift, worse_query, CVE-2026-111497 all require an installed app, an App Group, a browser
context, or a set-up device. Pre-activation there is no such context; the only code running is
Apple's Setup Assistant. **Verdict:** not reachable from this state, and the Brotli bug is patched
on this build anyway.

### Chain G — owner/server-side removal

```
owner removes device from Find My (iCloud.com → Devices → Remove from Account)
  → erase → normal activation
```

or

```
proof of purchase → Apple Support → Activation Lock removal
```

**Verdict:** the only route that ends with a normally functioning phone. The NVRAM `obliteration`
record with reason `Disembark` (2024-03-11) shows the device was remotely erased by the account
holder — the lock principal is that Apple ID, not a local secret. If the user is the owner, this is
a 10-minute account operation. If not, the seller must remove it or the device should be returned.

### Chain H — vphone-cli as a controlled comparison

vphone-cli (`Lakr233/vphone-cli` @ `7b60519`, public source) boots iOS 27.0.1 (`iPhone17,3`,
24A446) under QEMU/TCG with an emulated SEP and no baseband. Its "hacktivation" is the cleanest
available demonstration of what skipping L6 requires, because the mechanism is readable:

- Patch `system-mobileactivationd-boot-should_hactivate` rewrites `-[DeviceType should_hactivate]`
  in the arm64e `/usr/libexec/mobileactivationd`: `ldrb w0, [x0, #0x14]; ret` at `0x1002EC368`
  becomes `mov x0, #1; ret`. Two anchors (exact `LC_SYMTAB` selector and the relative method
  list in `__TEXT,__objc_methlist`) must resolve the same IMP before the write.
- The daemon-side branch is §1.3: a true getter makes `_dealwith_activation` write DataArk
  `Activated` and return before record validation. That is the whole skip.
- The patch is applied **offline** by `cfw install` to the restored rootfs, and the modified
  page's code-directory slot is re-hashed because TXM kills a stale slot on first page-in.

What the VM gets is not an activation record. It has `ActivationStateAcknowledged = true` but no
`activation_records/` and no device identity; free-team profiles then fail libmis
`checkTrustAndAuthorization` (`0xE8008026`) until a second patch bypasses it. The daemon has been
told not to ask Apple, and the rest of the system can tell.

| Edge | vphone guest | this phone |
|---|---|---|
| Rewrite the signed daemon | offline rootfs + re-sign | AFC content write denied; sealed rootfs |
| Re-attest the TXM slot | custom image | stock seal, no signing authority |
| Boot the patched daemon | CFW restore | no A14 bootchain primitive |
| Flip the live Boolean | binary already patched | needs daemon code exec |

`vphoned`'s `setup.skip` is a separate layer: the guest root daemon (VSOCK 1339, installed by
`cfw install`) writes the three `com.apple.purplebuddy` keys and resprings, which only matters
once the daemon already says `Activated`. Its own note says it: "The skip does not check
activation. On an unactivated guest SpringBoard still needs activation."

**Verdict:** a blueprint and a control experiment, not a route to activating the retail phone. It
cannot produce a ticket, model the SEP, or provision the baseband. The VM floor - ~100 GB free,
13 GB firmware, 16-32 GB RAM, 8+ cores, WSL2 - is also out of reach on this machine (C: 11.6 GB,
D: 24.6 GB free), so source review is the usable channel.

### 4.1 Chain graph, condensed

```
            ┌── A: daemon RCE ──► fake Activated ──► tethered UI only
USB ────────┤
            ├── B: forge record ──► needs Apple key ──► blocked
            ├── C: baseband/SEP ──► needs 0-day ──► blocked
            ├── D: bootchain ─────► needs 0-day ──► blocked (only durable route)
            └── E: config cache ──► AFC write denied ──► blocked

account/server ── G: Find My removal / proof of purchase ──► working phone
emulator ─────── H: control experiment (rootfs patch, no ticket)
```

---

## 5. Test matrix

Everything here is non-destructive and re-readable. "Risk" is what the test can change, not what
it can reveal.

| # | Test | Command | Expected signal | Risk | Status |
|---|---|---|---|---|---|
| 1 | Identity/state baseline | `python lab/tools/lockdown_snapshot.py --redact` | `Unactivated`, `V2`, `SKeyStatus=0` | none | done |
| 2 | Command surface | `python lab/tools/ma_command_probe.py` | 7 valid commands, rest `unknown` | none; state re-read | done |
| 3 | Online session flow | `python lab/tools/albert_probe.py --post-activation` | stages 1–3 OK, stage 4 buddyml | Apple sees device identity (normal activation metadata) | done |
| 4 | Parser corpus | `python lab/tools/ma_parser_probe.py` | errors only, daemon alive | daemon restart at worst | done |
| 5 | AFC opcode matrix | `python lab/tools/afc_gate_probe.py` | every content write `1` | creates inert 0-byte files | done |
| 6 | Syslog corroboration | `python lab/tools/syslog_capture.py --duration 210 --process mobileactivationd,launchd` | no crash/restart lines | none | done |
| 7 | AFC delete of residue | `python lab/tools/afc_tool.py rm <path>` | `PERM_DENIED` | none | done (denied) |
| 8 | Wi-Fi lockdown | `create_using_tcp` with `autopair=False` | `ConnectionTerminatedError` | none | done |
| 9 | Packet capture of activation | `pcap_device.py --duration 35 --trigger …` | USB-only; no Apple traffic from device | none | done |
| 10 | Lockdown flag-flip skip | `python lab/tools/lockdown_skip_probe.py` | write accepted, readback unchanged, services refused | writes `ActivationStateAcknowledged`/`ActivationState`/`BrickState`, restored | done |
| 11 | Options matrix | `python lab/tools/options_matrix_probe.py` | all 18 cases `Invalid IMEI/MEID.` | none; one record per session | done |
| 12 | Hidden command sweep | `python lab/tools/ma_hactivation_probe.py` | 60 names unknown; 15 themed options unchanged | none; state re-read | done |
| 13 | Ack flag vs AFC write | `python lab/tools/ack_flag_afc_probe.py` | `WRITE` status 1; connection killed | sets and restores `ActivationStateAcknowledged` | done |
| 14 | Diagnostics + heartbeat surface | `python lab/tools/service_surface_probe.py` | 3 read-only actions; no ticket/IMEI keys; Marco/Polo only | none; state re-read | done |

### 5.1 Stop conditions

Stop and do not proceed if a proposed step:

1. Writes NVRAM, Preboot, or rootfs, or requires a DFU restore — the phone is Find My locked and
   cannot be re-flashed without the owner.
2. Requires the owner's Apple ID password, a 2FA code, or a GSX/insider session — that is account
   takeover, not device research.
3. Requires disabling Find My or removing the device from the account — that is the legitimate fix,
   not a bypass; do it deliberately, not as a test.
4. Would run ApplePie/R1nderPest write stages — they cannot land, and the residue is permanent
   through AFC.
5. Comes from a paid "unlock service" asking for remote access or payment — the measured evidence
   says no such service can finish L6.

### 5.2 What would change the verdict

Only four events:

1. A public A14 BootROM/SEP exploit (durable patch) — Chain D.
2. A pre-activation RCE in `mobileactivationd` or another offered service — Chain A.
3. An Apple signing/oracle defect that yields a V2 ticket for an arbitrary IMEI — Chain B.
4. The account holder removes the device from Find My — Chain G.

Everything else — new repo activity, new "bypass" videos, support-page tables — is noise until it
maps to one of those four.

---

## 6. Decision

**There is no chain from this hello screen to a durable home screen on A14 / 27.2.1 with public
techniques.** The measured wall is L6: an Apple-signed V2 ticket bound to the IMEI, plus a daemon
that validates the record with factory certificates. The workspace repositories attack layers 1–5
or the account side; none attacks L6.

The daemon's local shortcut (§1.3) does not change that. It is gated by one Boolean in a signed
binary, so reaching it requires the same missing primitive - code execution in the daemon, or a
rootfs/bootchain write.

The plan, in order:

1. **If the user is the owner:** remove the device from Find My, or use proof of purchase with
   Apple Support. This is the only route with a guaranteed, durable result.
2. **If the user is not the owner:** return the device to the seller and require remote removal.
   A local bypass does not exist, and a "service" that claims one is monetizing the gap between
   the claim and L6.
3. **Research, if continued:** keep Chain A as the only local target. Build the harness against
   vphone-cli/vphone-windows with a mock daemon, fuzz the inner FairPlay structures rather than
   the outer plist, and treat a crash as the start of a chain, not a result. The prize is one
   Boolean (§1.3); the outcome is still tethered.
4. **Do not** run destructive payloads. The device cannot be restored without the owner, and the
   AFC residue cannot be removed.

---

## Appendix A — exact strings (for regression tests)

```
GetActivationStateRequest            → {'Value': 'Unactivated'}
CreateTunnel1SessionInfoRequest      → {'Value': {…}}            (46,442 B XML)
CreateTunnel1ActivationInfoRequest   → requires the real drmHandshake plist
HandleActivationInfoRequest          → Value must be a dict
HandleActivationInfoWithSessionRequest → Value must be raw Data
DeactivateRequest                    → {} (state unchanged)

HandleActivationInfoRequest({})      → Code=-2 "Failed to activate device."
  with ActivationInfo, no token      → Code=-1 "Invalid activation nonce."
  token + XML + signature            → Code=-2 "Failed to validate activation record with factory certificates."
  + randomness/structure             → Code=-1 "Invalid IMEI/MEID."

AFC write (any content opcode)       → status 1, connection terminated
AFC mkdir/rename/rm                  → status 10 PERM_DENIED
AFC MAKE_LINK                        → status 15 OP_NOT_SUPPORTED
AFC SET_FILE_TIME                    → status 0
syslog gate                          → __AFCActivationStateAllowsOperationOnPath, 0xE800400A
```

## Appendix B — command surface on 27.2.1

Valid (7): `GetActivationStateRequest`, `CreateTunnel1SessionInfoRequest`,
`CreateTunnel1ActivationInfoRequest`, `CreateActivationInfoRequest`,
`HandleActivationInfoRequest`, `HandleActivationInfoWithSessionRequest`, `DeactivateRequest`.

Unknown (the rest of the 28-name sweep): `ActivateRequest`, `GetActivationRandomnessRequest`,
`GetTicketRequest`, `GetBasebandTicketRequest`, `GetActivationLockStatusRequest`,
`GetActivationRecordRequest`, `SetActivationStateRequest`, `ClearActivationLockRequest`,
`GetUCRTRequest`, `SetUCRTRequest`, `GetAccountTokenRequest`, `GetDeviceInfoRequest`,
`GetFairPlayInfoRequest`, `GetSEPNonceRequest`, `CreateActivationInfoWithSessionRequest`,
`GetSessionInfoRequest`, `HandleSessionRequest`, `UnbrickRequest`, `GetBrickStateRequest`,
`GetActivationInfoRequest`, `SetActivationInfoRequest`.

The two commands added by today's sweep are the important ones: `CreateTunnel1ActivationInfoRequest`
and `CreateActivationInfoRequest` are the modern session flow, and they are exactly the host-to-
daemon parser boundary analyzed in §2.2.

## Appendix C — evidence index

| Artifact | Contents |
|---|---|
| `lab/snapshots/afc-gate-20261207-185315.json` | full AFC opcode matrix, both servers |
| `lab/snapshots/ma-command-20261207-185313.json` | 28-command sweep + state before/after |
| `lab/snapshots/ma-parser-20261207-185846.json` | 88 tunnel1 mutations + 33 record cases (15 shapes × 2 commands + 3 depths), counts, final state |
| `lab/snapshots/albert-probe-20261207-112006.json` | stages 1–4, buddyml detection |
| `lab/logs/syslog-20261207-185707.jsonl` | device log during parser corpus; no crash lines |
| `lab/logs/afc-gate-rerun.txt` | console transcript of the AFC matrix |
| `lab/logs/ma-parser.txt` | console transcript of the parser corpus |
| `lab/snapshots/lockdown-skip-20261207-192931.json` | flag-flip skip: write accepted, readback unchanged, services refused |
| `lab/snapshots/options-matrix-20261207-211202.json` | 18 validator `Options` cases, all `Invalid IMEI/MEID.` |
| `lab/snapshots/ma-hactivation-20261207-211607.json` | 60 hidden command names + 15 hactivation-themed options |
| `lab/snapshots/hactivate-request-20261207-211642.json` | focused retry: six value shapes, all unknown |
| `lab/snapshots/ack-flag-afc-20261207-211827.json` | `ActivationStateAcknowledged=true` + AFC content write: status 1 |
| `lab/snapshots/service-surface-20261207-213025.json` | diagnostics relay actions + IORegistry + heartbeat, 1.36 MB, searched for ticket fields |
| `lab/logs/service-surface.txt` | console transcript of the service surface pass |
| `docs/10-layer6-teardown.md` | source-level teardown of R1nderPest/tr4mpass |
| `docs/11-six-write-chain.md` | field-by-field six-write chain and write matrix |
| `lab/snapshots/rsd-sweep-20261210-215228.json` | 62-service RSD tunnel verdict matrix with ports |
| `lab/snapshots/rsd-daemon-probe-20261210-220402.json` | per-command replies from mobileactivationd, preboardservice_v2, mobile_image_mounter |
| `lab/snapshots/setup-state-20261210-221545.json` | setup prefs full dict + `SetupDone` read |
| `lab/snapshots/setup-setvalue-noop2-20261210-221700.json` | `SetProhibited` on the real domain |
| `lab/snapshots/setup-case-alias-20261210-221928.json` | capitalised alias write echoes but does not persist |
| `lab/logs/setup-notify-20261210-221835.jsonl` | notification-posting null result + activation_state control |
| `lab/snapshots/ld-services-20261210-224050.json` | hello-plane `StartService` verdicts; `mobilebackup*` = `InvalidService` |
| `lab/snapshots/ld-startservice-matrix-20261212-100430.json` | corrected 52-name USB hello matrix; 13 offered, `preboard*`/`crashreport*` spellings resolved |
| `lab/snapshots/ld-startservice-extra-20261212-100459.json` | second pass: crash-report names without `mobile.`, notification and mounter variants |
| `lab/snapshots/ld-preboard-20261212-100242.json` | `preboardservice_v2` OK on the hello session; other preboard spellings `InvalidService` |
| `lab/snapshots/preboard-create-20261212-094956.json` | `CreateStashbag` ×3 over RSD, all `Skip: True, Version: 2` |
| `lab/snapshots/preboard-create-usb-20261212-100338.json` | `CreateStashbag` ×3 over USB with syslog window (14,667 lines) |
| `lab/snapshots/preboard-corpus-20261212-100837.json` | nine malformed manifests, all `Skip`, no crash (7,140 syslog lines) |
| `lab/snapshots/insecure-notify-20261212-100626.json` | insecure notification proxy: registrations accepted, no relays, state unchanged |
| `analysis/dsc_hotd0g_hits2.txt`, `analysis/dsc_hotd0g_extra.txt` | 24B156 DSC marker counts for the hotd0g selectors (main sub-caches + dyldreadonly) |
| `lab/logs/syslog-20261210-223129.jsonl` | 150 s UI capture: Locked-to-Owner CoverSheet, CC/NC denials, dismiss back to Setup |
| vphone-cli @ `7b60519` — `.../ExecutablePatches/MobileActivation/CustomFirmwareMobileActivation.swift` | patch site, replacement bytes, two-anchor resolution |
| vphone-cli — `Research/0_binary_patch_comparison.md` | patch table; entry 17 records the hacktivated guest's missing `activation_records/` |
| vphone-cli — `Research/Firmware/tvos_27_setup_input.md` | tvOS 27.2 RE: `should_hactivate`, `_use_hactivation`, `_dealwith_activation`, DataArk writes |

**Sensitive:** `lab/device-info.json`, `lab/logs/syslog-*.jsonl`, and `lab/snapshots/*` contain
UDID/serial/IMEI. Do not publish. The transcripts above are redacted by construction.

## Appendix D - CVE catalog verdict (2026-12-07 22:40)

The 27.x line has 344 published CVEs: 163 in 27.0 (APPLE-SA-149034), 172 in 27.2
(APPLE-SA-149230), 9 in 27.2.1 (APPLE-SA-149715). The sets do not overlap. Full catalog,
mechanisms, surface map and per-CVE relevance: `cve/`.

Three results fix the CVE route:

1. **Zero entries name the activation stack.** A full-text scan of all 344 for
   `activat|lockdown|dataark|ticket|imei|skey` returns nothing. `mobileactivationd`,
   `lockdownd`, DataArk and the V2 ticket have never had a published CVE in this window.
2. **Every pre-activation-reachable entry is fixed on 24B156.** The reachable set is the
   pre-activation radios (Wi-Fi 7, Bluetooth 10, baseband 5), USB (3) and the conditional
   Setup web sheet (37 WebKit-class). All are fixed in 27.0, 27.2 or 27.2.1. Only 24B156 is
   signed for iPhone13,2, so the pre-fix builds the public PoCs target cannot be installed.
3. **Host hardware closes the radio tests.** This PC has Ethernet only: no Wi-Fi adapter, no
   Bluetooth adapter. Frame-level reproduction of the Wi-Fi/BT CVEs is impossible here.

The closest published primitives and why each fails: certificate validation (CVE-2026-112652,
86881) is app-context and fixed; trust-paired file read/write (84598, 112612) is fixed and its
services are activation-gated; USB OOB read (112479) is fixed and read-only; Bluetooth UAF
(113970) and brotli OOB write (111497) are fixed in 27.2.1; kernel/root/sandbox entries all
require an app that cannot exist pre-activation.

A published chain would need initial radio/USB code exec + exploit development + sandbox
escape + kernel LPE + a DataArk/rootfs write, with every published stage patched. The
unexhausted surfaces are the reachable lockdown services (`pcapd`, `diagnostics_relay`,
`crashreport*`, `syslog_relay`, `AFC`, `heartbeat`, `mobileactivationd`, and the five
listed in App. I) and the Setup captive-portal sheet. USB is testable now; the sheet needs
an external AP.

---

## Appendix E — RSD tunnel surface (2026-12-10)

The userspace RSD tunnel (`UserspaceRsdTunnel`, no Developer Mode, 27.2.1/24B156) was
swept end to end. Full matrix: `lab/snapshots/rsd-sweep-20261210-215228.json`
(reproducer: `lab/tools/rsd_service_sweep.py`).

**Sweep result:** 62 services; 18 `ALLOWED`, 23 `ServiceProhibited`, 19 no check-in reply.

- The `*.shim.remote` alias is **not** a bypass. Its check-in starts the underlying
  lockdown service and returns the same `StartService` gate (`ServiceProhibited`) that
  lockdown applies. `springboardservices`, `axAuditDaemon`, `installation_proxy`,
  `house_arrest`, `file_relay`, `misagent`, `amfi.lockdown`, `webinspector`, `MCInstall`,
  `companion_proxy`, `mobilebackup2`, `mobilesync`, `pcapd`, `commcenter` all remain
  prohibited through the tunnel.
- The daemons that are not behind that gate are directly reachable: `mobileactivationd`,
  `diagnostics_relay`, `iosdiagnostics.relay`, `afc`, `crashreport*`, `preboardservice_v2`,
  `notification_proxy`, `syslog_relay`, `os_trace_relay`, `mobile_image_mounter`,
  `PurpleReverseProxy.Ctrl/Conn`, `carkit.service`, `heartbeat`.

**Per-command probe** (`lab/tools/rsd_daemon_probe.py`, snapshot
`lab/snapshots/rsd-daemon-probe-20261210-220402.json`). The shim serves **one request per
connection**; the daemon closes after the reply, so every command needs a fresh check-in.

| Service | Command | Live reply |
|---|---|---|
| mobileactivationd | `GetActivationStateRequest` | `{'Value': 'Unactivated'}` |
| mobileactivationd | `CreateTunnel1SessionInfoRequest` | `Value` = {`CollectionBlob`, `HandshakeRequestMessage`, `UniqueDeviceID`} |
| mobileactivationd | unknown names (`GetBrickStateRequest`, `GetActivationInfoRequest`, `GetSessionInfoRequest`, `GetActivationRandomnessRequest`, `GetSEPNonceRequest`, `NoSuchCommandRequest`) | `Received unknown command: <name>` |
| preboardservice_v2 | old / unrecognized commands (`GetStashbag`, `GetInfo`, `ListStashbags`, `NoSuchCommand`) | `{'Error': True, 'Version': 2}` |
| preboardservice_v2 | `CreateStashbag` (empty, binary, or malformed `Manifest`) | `{'Skip': True, 'Version': 2}` (App. I) |
| mobile_image_mounter | `CopyDevices` | `{Status: Complete, EntryList: []}` |
| mobile_image_mounter | `LookupImage` (`Personalized`, `Developer`) | `{Status: Complete, ImageSignature: []}` |

The RSD path therefore adds **protocol parity, not a new primitive**: the same seven
mobileactivationd commands answer identically to lockdown, and no state changes. The
preboard service distinguishes its one recognized command from the old set: `CreateStashbag`
returns `{Skip: True, Version: 2}` for every manifest shape, while `GetStashbag`,
`GetInfo`, `ListStashbags` and unknown names return a bare `Error: True` immediately. No
stashbag was created or committed, and the later USB corpus (App. I) shows the same
command tier with no crash.
No image is mounted, so `LookupImage` is empty and `MountImage` remains an Apple-IM4M
write that was not attempted.

`diagnostics_relay` was separately enumerated (`lab/tools/diag_relay_enum.py`,
`lab/captures/diag-enum-20261210-215231.json`): `All` returns only `GasGauge`, `HDMI`,
`NAND`, `WiFi`; there is no process, kill, notification, activation, or brick command.
The only implemented actions are `All`, `GasGauge`, `WiFi`, `NAND`, `MobileGestalt`,
`IORegistry`.

**Scene-stack evidence (home gesture).** The 5-minute AT capture
(`lab/logs/syslog-20261210-213159.jsonl`, full stack blocks in
`lab/logs/stack-dump.txt`) shows the same resolved stack for every AT Home press:

```
CoverSheet: ⬇
HomeButtonConsumer: ownsHomeGesture; FGActive; suppressedBundles: purplebuddy; suppressedScenes: 1
Switcher:          FGActive; suppressedBundles: purplebuddy; suppressedScenes: 1
HomeScreen:        BG
```

`physicalButtonSceneTargets` is `HomeScreen`, and the fluid-switcher pan recognizer is
refused with "the switcher does not own the home gesture". In other words the Home event
is delivered and then **suppressed for purplebuddy by SpringBoard's bricked-setup
policy**, not lost in the HID layer. The cover sheet never leaves the stack. One
reachability animation did run (21:33:21), confirming the home-affordance region is live
even while the press path is suppressed.

## Appendix F — setup preferences are read-only (2026-12-10)

`SetupDone` lives in the real prefs domain `com.apple.purplebuddy`
(`/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist`, string present in
`lockdownd`). Lockdown can read it but cannot write it:

| Request | Result |
|---|---|
| `GetValue` domain `com.apple.purplebuddy`, key `SetupDone` | `False` |
| `GetValue` domain `com.apple.purplebuddy`, no key | full dict: `HSA2UpgradeMiniBuddy3Ran=True`, `PaymentMiniBuddy4Ran=True`, `SetupDone=False`, `lastPrepareLaunchSentinel=[2026-12-10 15:34:11, 1]`, `setupMigratorVersion=13` |
| `SetValue` domain `com.apple.purplebuddy`, key `SetupDone` | **`SetProhibited`** |
| `GetValue` domain `com.apple.PurpleBuddy` (capitalised alias) | same full dict, key ignored |
| `SetValue` domain `com.apple.PurpleBuddy`, key `SetupDone` | accepted, response echoes `Value: True`; the real lowercase domain still reads `False` |

The capitalised alias is a read-only view with a write that goes nowhere — the echo is
the written value, not a persisted change. Snapshots:
`lab/snapshots/setup-state-20261210-221545.json`,
`lab/snapshots/setup-setvalue-noop2-20261210-221700.json`,
`lab/snapshots/setup-case-alias-20261210-221928.json`.

The Darwin side was tested as well. Posting `com.apple.purplebuddy.setupdone` and
`com.apple.purplebuddy.setupexited` produces **no** device reaction; the control
`com.apple.mobile.lockdown.activation_state` immediately produces
`Setup: Activation State Changed, isActivated = 0` / `Check Activation! State = 0
Activated = 0`. The post channel works, so the null result means Setup does not treat
those names as a dismissal signal. Capture: `lab/logs/setup-notify-20261210-221835.jsonl`.

Conclusion for both appendices: the tunnel and the setup-pref channel are measured and
closed. Neither yields a home-screen transition on 24B156; the bricked-setup suppression
is enforced inside SpringBoard after the event is delivered.

## Appendix G — the Locked-to-Owner pane is CoverSheet, and CC/NC die in the gesture arbiter (2026-12-10)

Source: `lab/logs/syslog-20261210-223129.jsonl` (150 s, 22:31:31–22:34:01, 244,894
entries). Extracts: `lab/logs/stack-dump-223129.txt` (ZStack blocks),
`lab/logs/cc-nc-window-223129.txt`, `lab/logs/touch-window-223129.txt`. Reproducers:
`lab/tools/stack_summary.py`, `lab/tools/denial_count.py`, `lab/tools/window_grep.py`.

**Wording and source.** At 22:33:23.160 pid 188 (`findmydeviced`) resolves
`FindMyDevice.framework/<lang>.lproj/Localizable.strings` for 30+ locales and pulls key
`FM_ACTIVATION_LOCK_ENABLED_IPHONE_TEXT`:

```
result: iPhone Locked To Owner        (en, en_AU, en_PH)
result: iPhone durch Eigentümer:in gesperrt   (de)
result: ‏iPhone اونر کے ذریعے لاک کیا گیا ہے  (ur)
```

So the pane the operator sees is Apple's Find My activation-lock banner rendered on the
lock screen, not a purplebuddy scene. The ZStack confirms the transition:

```
22:33:23.198 Resolved Stack (update(CoverSheet)) [
    CoverSheet: ownsHomeGesture; FGActive; suppressedBundles: purplebuddy->(none); suppressedScenes: 1->0,
    HomeButtonConsumer: ownsHomeGesture: Y->N; FGActive->BG; suppressedBundles: purplebuddy->(none); ...
    Switcher: FGActive->BG; ...
]
22:33:23.230 Updated sceneID:com.apple.purplebuddy-default: foreground = NO, underLock = YES (policy: Enforce)
```

Entering the pane pushes `purplebuddy` to the background with `underLock = YES` and hands
home-gesture ownership to CoverSheet with the setup suppression cleared. The pane is a
cover sheet *above* Setup, not a fifth screen of Setup.

**The only gesture that works there is the cover-sheet dismiss, and it lands in Setup.**
At 22:33:47.167 a bottom-edge pull starts; at 22:33:47.220 `Dismiss gesture: Began
position: 783.333 velocity: -374.463`; at 22:33:47.292 the recognizer ends dismissed. A
`SBFAuthenticationAssertion … reason: UI unlocked; type: KeybagUnlock` is created (no
passcode is set, so no credential prompt), then:

```
22:33:47.297 Requested update preferences for <CoverSheet> with reason: relinquishing home gesture ownership
22:33:47.304 Resolved Stack (update(CoverSheet)) [
    CoverSheet: suppressedBundles: (none)->purplebuddy; suppressedScenes: 0->1,
    Switcher: ownsHomeGesture: N->Y; BG->FGActive; ...
]
22:33:47.311 Updated sceneID:com.apple.purplebuddy-default: foreground = YES, underLock = NO (policy: Enforce)
```

The dismissal reverses the 22:33:23 stack and foregrounds Setup Assistant (pid 6216).
It does not reach `HomeScreen`, which stays `BG` in every block; the home path remains
`suppressedBundles: purplebuddy`.

**Entry path.** Operator-observed: on a fresh boot, swipe-up goes Locked-to-Owner cover
sheet → Setup Assistant language/country, then the Apple `FMIPLockChallenge` pane (masked
owner). In this capture Setup was already running, so the 22:33:47 dismissal merely
re-foregrounded pid 6216; the language list is Setup's first-run screen, not a cover-sheet
page. The SOS → X route returns to the same cover sheet; the immediate trigger measured
here is a `kind:lock` button event delivered to the purplebuddy button consumer at
22:33:22.554, and both routes converge on the same `update(CoverSheet)` state at
22:33:23.198.

**Control Center / Notification Center, measured with AT idle.** Three top-right pulls
(22:33:28.1, 22:33:29.4, 22:33:40.8) and several top-left pulls (22:33:31.4 onwards) were
delivered to SpringBoard and refused before hit-testing:

| Attempt | Arbiter lines | Result |
|---|---|---|
| top-right (CC) | `Not allowing the present gesture to begin because system gestures aren't allowed.` → `Not allowing gesture because lockscreen suppresses CC.` → `Not allowing the present gesture to begin because Control Center isn't allowed at this time.` → `Not allowing the status bar pull down gesture to begin because the Control Center gesture isn't allowed at all.` | `SBCoverSheetPresentationGestureRecognizer` and `SBScreenEdgePanGestureRecognizer` both refused; no CC scene appears |
| top-left (NC) | `SBGrabberTongue gestureRecognizerShouldBegin … CoverSheetGrabberTongue-edgePullGestureRecognizer-1` → `Not allowing the present gesture to begin because system gestures aren't allowed.`; `DeckGrabberTongue-edgePullGestureRecognizer-4` → `Preventing the switcher bottom edge gesture because switcher doesn't own the home gesture.` | the touch runs as `swipe-locked` and is then `cancel`led; no NC scene appears |

Counts over the capture: `lockscreen suppresses CC` ×6, `Control Center isn't allowed` ×6,
`system gestures aren't allowed` ×17. There is **no** NC-specific refusal string — NC dies
on the same `system gestures aren't allowed` gate.

This is not the AT assertion. The accessibility participant is absent from every stack block
between 22:33:17.549 and 22:33:57.740; at 22:33:28.065 BackBoard logs `Assuming system
gestures are possible`, and at 22:33:28.120 SpringBoard itself withdraws gesture capability
(`System gestures no longer possible … causedByTouchStream … SpringBoard`). The denial is
SpringBoard's `SBSystemGestureManager` policy, evaluated before the cover-sheet view can
see the touch.

**What this changes.** CC/NC are not "unreachable because AssistiveTouch ate the swipe";
they are hard-denied by the same bricked-setup policy that suppresses Home, with two
distinct reasons (`lockscreen suppresses CC`, `switcher doesn't own the home gesture`).
Clearing either requires a SpringBoard state change, not HID injection or an extra overlay.
The Locked-to-Owner pane's single exit returns to Setup Assistant, so no sequence of
cover-sheet gestures reaches `HomeScreen` while `suppressedBundles: purplebuddy` is set.

## Appendix H — legacy bypass repos, measured dead (2026-12-10)

### H.1 iOS-Activate-master — 2011 MobileBackup restore of setup prefs

The repo (`iOS-Activate-master/Activate.c`) is Luke Young's 2011 Spirit-derived activator.
It opens `com.apple.mobilebackup`, sends a `kBackupMessageRestoreRequest`, and pushes one
file into `HomeDomain` at `Library/Preferences/com.apple.purplebuddy.plist`. The shipped
plist is 112 bytes, four keys:

```
GuessedCountry = US
SetupDone      = True
Language       = en
Locale         = en_US
```

Its own README says it does not work because the device refuses lockdown connections in
activate mode. On 24B156 that is still true, and now measurable at the service gate. Live
`StartService` verdicts on the hello session (`lab/tools/ld_service_verdicts.py`, snapshot
`lab/snapshots/ld-services-20261210-224050.json`):

| Service | Verdict |
|---|---|
| `com.apple.mobilebackup` | `InvalidService` |
| `com.apple.mobilebackup2` | `InvalidService` |
| `com.apple.mobile.house_arrest` | `InvalidService` |
| `com.apple.mobile.installation_proxy` | `InvalidService` |
| `com.apple.springboardservices` | `InvalidService` |
| `com.apple.mobile.MCInstall` | `InvalidService` |
| `com.apple.misagent` | `InvalidService` |
| `com.apple.mobilesync` / `com.apple.mobile.sync_data_class` | `InvalidService` |
| `com.apple.mobile.notification_proxy` | OK |
| `com.apple.afc` | OK |

So the restore message cannot even be sent: `mobilebackup`/`mobilebackup2` are not in the
hello whitelist. The pre-activation lockdown plane serves the thirteen services tabulated in
`docs/07` and App. I; `house_arrest`, `installation_proxy` and `springboardservices` are
likewise refused. Three independent reasons the tool is dead here:

1. **Service gate.** `mobilebackup` and `mobilebackup2` are not in the hello whitelist
   (`InvalidService`), and the RSD shims return `ServiceProhibited` (App. E). No transport,
   no restore.
2. **The flag is not the gate.** `SetupDone` is a Setup Assistant progress bit; the real
   domain reads `False` and `SetValue` is `SetProhibited` (App. F). A 2011 four-key plist
   also carries none of the current state keys (`setupMigratorVersion`, `SetupState`,
   `lastPrepareLaunchSentinel`).
3. **The layer is wrong.** Even a successful write changes Setup's display state, not the
   activation record. `_verify_activation_record_certificates` validates against Apple-rooted
   trust and the V2 ticket is bound to the IMEI (§1, L6). Activation Lock is cleared by the
   owner's server-side Find My record, not by a preferences file.

Verdict: dead at the service gate before any write stage; the write stage would not clear
Activation Lock anyway. No further runs.

### H.2 iCloud-bypass-via-USB — checkra1n + SSH + `mv Setup.app`

The repo is a 2019-era SSH relay, not an activation tool. `README.MD` step 3 requires a
checkra1n jailbreak; `bypass.py` forwards local port 2222 to usbmux port 44 (the jailbreak
SSH), logs in as `root`/`alpine`, and runs:

```python
command = "cd /;mount -o rw,union,update /;cd /Applications;mv Setup.app Setup.app.bak;uicache -a;" \
          "killall -9 SpringBoard"
```

Verdict on this device: **not reachable, and destructive even if it were.**

- **No jailbreak.** checkra1n is a checkm8 exploit, and checkm8 exists in A5–A11 BootROM.
  iPhone 12 is A14; there is no checkra1n boot for it, so port 44 never opens.
- **No SSH pre-activation.** Even ignoring the SoC, the hello session exposes the thirteen
  services in `docs/07`; no shell service is among them.
- **The write is excluded.** `mount -o rw,union,update` + `mv /Applications/Setup.app` is a
  rootfs mutation, and this lab's rule is non-destructive only. It is also blocked on 27.x by
  the sealed system volume (SSV), where `/Applications` is on the sealed root.
- **Wrong layer again.** Deleting Setup.app changes which UI can run; it does not clear the
  activation record or the FMIP lock state. The record is still `Unactivated`, and SpringBoard's
  bricked-setup suppression is keyed to that state, not to the presence of the app bundle.

Historically this worked because Setup Assistant was the only broker of the brick state and
`/` was writable after a jailbreak. Neither premise holds on A14 / 27.2.1.

### H.3 Legacy-iOS-Kit — device matrix stops below A14

`Legacy-iOS-Kit` is a restore/SSH-ramdisk toolkit. Its README states support for "all 32-bit
iOS devices, and some 64-bit devices (A7-A13)"; iPhone 12 (A14) is outside the matrix, and the
tool is Linux/macOS only. Its activation-adjacent features do not create a path either:

- `--activation-records` dumps/stitches records for **A5/A6-class, already-activated** devices
  (`restore.sh:1886`), and the unactivated branch is gated to 32-bit (`restore.sh:8940`).
- "Attempt Activation" drives `ideviceactivation`, i.e. Apple's activation servers with the
  owner's credentials — the legitimate account path, not a bypass.

Verdict: **not applicable** to this device; nothing to run. It is a useful recovery toolkit
for checkm8-era hardware, not an L6 attack on A14.

## Appendix I — six more repos, preboard over USB, corrected service surface (2026-12-12)

This pass triaged the six repositories that surfaced after the 2026-12-10 sweep and
re-measured two things the earlier passes had left imprecise: `preboardservice_v2` over
the USB hello session, and the StartService surface itself. No new primitive. It corrects
the preboard command description and the eight-service count, and records #23 as falsified.

### I.1 Repository triage

| Repo | Claim | Decisive fact | Verdict |
|---|---|---|---|
| **hotd0g** | Sandbox escape, iOS 15.0–27.3 RC: `siriactionsd` `resolveBookmarkData:completion:` + `PhotosFileProvider` traversal grants mobile-owned read/write under `Containers`, `Media`, `Library` | Needs a running app to hold the XPC call. Pre-activation there is no app runtime, `installation_proxy` is `InvalidService` (App. H), and `com.apple.siri.VoiceShortcuts.xpc` is in neither measured surface. The selectors exist in 24B156's DSC (I.3), so the framework was not stripped; the block is reachability, and whether the bug survives on 24B156 is moot without a caller | **NOT REACHABLE** — no caller exists before Setup completes |
| **icloud-bypass-server** | Local `albert.apple.com` spoof (XAMPP) answers activation requests | Its own README concedes signed cert + `accounttoken` are rejected; host-side L4/L6 validation already measured closed (§2.2, App. B) | **DEAD** |
| **record11** | Serial-based `ticket.php` iPhone activation | Legacy iPad2,1 / iOS 9.3.5 path; README says Apple closed iPhone ticket generation in Aug 2025; no A14 or 27.2.1 input | **DEAD** |
| **appbug** | Albert SIM-lock checker | Server-side query only; no device write, no record | **NOT A BYPASS** |
| **iDeviceActivator** | GTK front end | Wraps `ideviceactivate`: Apple's server path with the owner's credentials | **ACCOUNT** |
| **ios-26-activation-research** | 31 findings, 28 writeups; #23 preboard crash; #02 service surface | Repo contains four submission directories; `documentation/` and `scripts/captive_portal` named by the README are absent. #23 falsified live (I.2). #02 restates the already-measured surface. #40/#42 are macOS-only. #04/#15/#24/#01 are component-level and stop at L4/L6 | **DEAD / INCOMPLETE** |

hotd0g was the only claim with a real mechanism. It is a post-activation sandbox escape:
every path in `Hotd0gShim.m` starts from `xpc_connection_create_mach_service` inside a
signed app. On an `Unactivated` device with no app install surface, there is nothing to
run. The DSC scans (`scripts/dsc_hotd0g_scan2.py`, `scripts/dsc_hotd0g_extra.py`; outputs
`analysis/dsc_hotd0g_hits2.txt`, `analysis/dsc_hotd0g_extra.txt`) confirm the framework
ships in 24B156; string presence is not proof of a gate, and it does not make the code
callable.

### I.2 Preboard `CreateStashbag` over USB, live

`com.apple.preboardservice_v2` is in the USB hello whitelist on 24B156
(`lab/snapshots/ld-preboard-20261212-100242.json`); the `com.apple.mobile.preboard*`
spellings are `InvalidService`. Of every command name probed, exactly one is recognized:

| Request | Reply | Time |
|---|---|---|
| `CreateStashbag`, no `Manifest` | `{Skip: True, Version: 2}` | 0.05 s |
| `CreateStashbag`, `Manifest` = empty data / 64 zero bytes / ASCII junk | `{Skip: True, Version: 2}` | 10.05 / 10.05 / 10.03 s |
| `CreateStashbag`, `ManifestVersion` = `"1"` / `[1,2,3]` / `{"x":1}` | `{Skip: True, Version: 2}` | 10.05 / 10.05 / 10.03 s |
| `CreateStashbag`, `ManifestVersion` = `1` (integer) | `{Skip: True, Version: 2}` | 0.05 s in the probe; ~9 s over RSD |
| `CreateStashbag`, nested plist / binary plist of `{}` | `{Skip: True, Version: 2}` | 10.05 / 10.05 s |
| `GetStashbag`, `GetInfo`, `ListStashbags`, `NoSuchCommand` | `{Error: True, Version: 2}` | immediate |

The delay is a service-side wait on the stashbag path, not parsing cost: every corpus
request carrying a `Manifest` key took 10.03–10.05 s and returned the same `Skip`, while
the request without the key returned in 0.05 s. In the earlier USB probe the wait surfaced
on the third connection (9.05 s) after two fast replies; the RSD probe likewise answered
the first request in 0.06 s and the next two in ~9 s. Whatever schedules it, it is not
proportional to input size — 1 byte, 64 bytes, and a nested ~300-byte plist all hit 10 s
in the corpus. The connection stayed up for all nine corpus cases (`outcome: reply` ×9).

Two things follow. First, #23's crash claim is falsified: a `ManifestVersion: 1`
manifest returns the same `Skip` as every other shape, the service never drops the
connection, and the 7,140-line syslog window has no `SIG*`, `EXC_*`, `ReportCrash`,
`panic`, or respawn line (`lab/logs/preboard-corpus-20261212-100837.jsonl`; 45 keyword
matches, all preboard connection/sandbox noise). The daemon does not parse attacker data
into a fault. Second, `{Skip: True}` is the service declining to build a stashbag in
this state — the answer is invariant across content, so there is no version/command
enumeration channel and no stashbag was created.

### I.3 The service surface is 13, not 8

The eight-service figure came from the first `svc_enum` pass, which used guessed names and
missed real spellings. The corrected matrix (52 names, plus a 14-name second pass;
`lab/snapshots/ld-startservice-matrix-20261212-100430.json`,
`ld-startservice-extra-20261212-100459.json`) shows **13 offered** on the USB hello
session:

```
com.apple.mobileactivationd          com.apple.afc
com.apple.mobile.heartbeat           com.apple.mobile.diagnostics_relay
com.apple.pcapd                      com.apple.syslog_relay
com.apple.mobile.notification_proxy  com.apple.mobile.insecure_notification_proxy
com.apple.os_trace_relay             com.apple.mobile.mobile_image_mounter
com.apple.preboardservice_v2
com.apple.crashreportmover           com.apple.crashreportcopymobile
```

- The crash-report pair is offered **without** the `mobile.` prefix; the
  `com.apple.mobile.crashreport*` names are `InvalidService`.
- `com.apple.iosdiagnostics.relay` exists but terminates the connection without a frame
  (`ConnectionTerminatedError`) — neither a usable surface nor a protocol answer.
- The five additions over the old list are `notification_proxy`,
  `insecure_notification_proxy`, `os_trace_relay`, `mobile_image_mounter`, and
  `preboardservice_v2`.
- `mobile.insecure_notification_proxy` was probed: six activation/setup names registered,
  both setup-done names posted, zero notifications relayed, state unchanged
  (`lab/snapshots/insecure-notify-20261212-100626.json`). The secure proxy behaves the
  same (App. F).

The DSC check for hotd0g used the SystemOS image `<ipsw-cache>\SystemOS_141-08646-234.dmg`.
Marker counts in 24B156: `resolveBookmarkData` ×8 (five in `dyld_shared_cache_arm64e.44`/`.73`, three in
`.26.dyldreadonly`), `allowFileBookmarksAccess` ×1 (`.26.dyldreadonly`),
`VCVoiceShortcutManagerAccessWrapper` ×23, `com.apple.siri.VoiceShortcuts.xpc` ×3.
`.79.dyldlinkedit` did not scan (dissect `StopIteration`), so these are lower bounds.
The framework's strings are present; the reachability argument above is what closes the
claim, not absence of code, and the scan does not prove the bug is still live.

### I.4 What changed

- #23 (`preboard service DoS`) is **falsified** on 24B156 by three RSD requests and a
  nine-case USB corpus, with syslog coverage.
- The preboard command tier is **one command**, `CreateStashbag` → `Skip`; the old
  command set returns `Error`.
- The hello surface is **13 services**; the old eight-service list was a naming artifact,
  not a policy change.
- hotd0g is a real sandbox escape that **cannot be reached** pre-activation.
- The other five repos add nothing at any layer.

No new primitive, crash, or parser bug. Layer scoreboard unchanged: L1 open, L2
bypassable, L3 solved, L4 Apple-rooted, L5 solved, L6 blocked.

## Appendix J — Setup.app's local inputs and the Trust result (2026-12-14)

### J.1 The Find My pane is an activation-server page

The page the operator sees above Setup is produced by the activation RemoteUI
flow. In `Setup.app` (24B156, image base `0x100000000`) the page dispatch is:

```
0x100083ba0  -[ActivationController remoteUIController:willPresentObjectModel:modally:]
0x100083c84      CFSTR("FMIPLockChallenge")   -> present local challenge controller
0x100082924  -[ActivationController _activateWithPasscode:fromObjectModel:]
0x10008384c      CFSTR("FMIPLockPasscode")    -> passcode variant
```

Both names are read from the object model, i.e. the response to the activation
request. The dismissal predicate and the credential check are server-side; the
masked owner and the page name come from that response. The exception is the
device passcode variant, which this unit does not have (App. G: no passcode
set), and even that only proves local ownership, not the Find My record.

### J.2 Demo flags are record fields, not a local switch

```
0x10004dbdc  -[BuddyActivationRecord initWithActivationRecordDictionary:]
                 self->_flags = [dict[@"DeviceConfigurationFlags"] integerValue]
0x10004dd78  -impliesDemod       (flags & 6) != 0
0x10004de38  -impliesEarlyExit   false when (flags & 4) && (flags & 1), else impliesDemod
```

`DeviceConfigurationFlags` is part of the signed activation record. A
self-authored dictionary is not accepted by `mobileactivationd` (L6), and the
host has no way to replace the record the server returns.

### J.3 The debug restore-state file cannot be armed pre-activation

```
0x100030900  +[BuddyRestoreState _debugRestoreStateFileURL]
                 buddyPreferencesInternal -> objectForKey:@"DebugRestoreStateFile"
                 -> [NSURL fileURLWithPath:]
0x100030bdc  +[BuddyRestoreState _loadDebugRestoreStateFileIfNeededIntoPreferences:]
                 gates: shared buddyPreferences, _BYSetupAssistantHasCompletedInitialRun()==NO,
                        showiCloudRestoreOnLaunch absent, URL non-nil, file exists
                 then  dictionaryWithContentsOfURL: -> _loadModernState:
                       -> currentConfiguration.buildVersion -> setProductBuild:
                       -> persistUsingPreferences:
```

Live reads of the trusted session
(`lab/snapshots/trust-20261214-153038.json`):

```
com.apple.purplebuddy:
  SetupDone = False
  SetupState = WaitForActivation
  Language = en, Locale = en_US, GuessedCountry = [SG], setupMigratorVersion = 13
  DebugRestoreStateFile -> MissingValue
  showiCloudRestoreOnLaunch -> MissingValue
com.apple.purplebuddy.internal / .notbackedup:
  every tested key -> MissingValue
```

`SetValue` into these domains is `SetProhibited` (App. F). Without the
preference the loader returns before it opens any file, so the debug path is
inert on this unit. `mobilebackup2`/`house_arrest` would be the only host
routes to a pending restore state; both are `InvalidService` in the hello
allow-list.

### J.4 Trust pairing changes authentication, not the allow-list

After the operator accepted the Trust prompt on 2026-12-14:

| Measurement | Value |
|---|---|
| `LockdownClient.paired` | `True` |
| Offered services | 13 / 25, identical to the untrusted list |
| `installation_proxy`, `house_arrest`, `streaming_zip_conduit`, `atc` | `InvalidService` |
| AFC root | `/var/mobile/Media` |
| AFC `/var`, `/var/mobile/Library/Preferences` | `status 8` (not found / outside root) |
| `ActivationState` | `Unactivated`, `BrickState=true` |

The allow-list is keyed to activation state, not pairing. The trusted session
does not expose the Setup preferences as writable and does not add an app
runtime. The daemon probes agree: the command sweep
(`lab/snapshots/ma-command-20261214-153656.json`) has the same 7 recognized
commands and identical replies to the pre-trust run, with only `NSError`
pointer addresses differing; the ten-case Options matrix
(`lab/snapshots/ma-options-20261214-153824.json`) matches
`ma-options-20261208-020957.json` case for case (nine
`Failed to verify account token signature.`, one
`Activation record is missing the account token XML.`).

### J.5 `diagnostics_relay` has no mode entry

Twelve names (`GetUserInterfaceStatus`, `GetMode`, `DiagnosticsMode`,
`EnterDiagnosticsMode`, `ExitDiagnosticsMode`, `Enter`, `Exit`, `Run`,
`ProcessList`, `GetProcessList`, `LaunchApplication:`, `OpenApplication:`)
all returned `UnknownRequest`; `MobileGestalt` returned `Success` before and
after (`lab/snapshots/diag-mode-20261214-110559.json`). No `InDiagnosticsMode`
key and no new process. This was the last service-side candidate for starting
a second app runtime pre-activation.

### J.6 What is left

The local input surface is now fully enumerated and closed: server page,
server record, absent preference, no mode command, no trust effect. A durable
skip still requires either the owner's Find My removal or a memory-safety bug
in one of the 13 reachable daemons' host-facing parsers. The least covered of
those is `afcd` path canonicalization; `mobileactivationd` remains the highest
value target because it runs pre-activation and consumes host plists. No new
primitive, crash, or parser bug in this pass.
