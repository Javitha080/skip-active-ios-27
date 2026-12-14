# Activation Lock research — iPhone 12 (A14) / iOS 27.2.1

Scope: the nine repository trees in this workspace (the original seven plus
`iOS-Activate-master` and `Legacy-iOS-Kit`, triaged 2026-12-10), plus what a live-device study
of iOS 27.2.1 documents. No device was modified during this review.

## 0. Bottom line

**None of these repositories can bypass Activation Lock on an iPhone 12 running iOS 27.2.1.**
This is not a matter of finding the right flag or the right fork:

- `checkm8` (the only public BootROM exploit used by the free tools) stops at A11. The iPhone 12
  is A14.
- The A12+ "Path B" in tr4mpass is not an exploit. Its identity step is unfinished, and its
  activation record cannot pass the baseband-ticket check.
- Neither "active" repository attacks layer 6. tr4mpass Path B aborts at step 2/10 on every run
  (`path_b.c:110` clears the USB handle that `path_b_identity.c:336` requires), and its step 6
  fabricates the handshake for a "patched mobileactivationd" that does not exist on signed iOS.
  R1nderPest's payload service is alive but serves a static iOS 26.1 / US-unit payload and
  returns HTTP 500 for 27.2.1. Details: `docs/10-layer6-teardown.md`.
- ApplePie's vector (crafted Books/Downloads SQLite assets) stopped being processed on iOS 26.3
  in live testing, and its support check will still call a 27.2.1 iPhone 12 "Supported" because
  it only checks whether *a* MobileGestalt dump exists for the model.
- iActivator is not a bypass. It activates through Apple's servers and needs the owner's Apple ID
  or an unlocked device.
- appleservices is an Apple-ID/account client, not a device activator.
- The only repository that tells the truth about 27.2.1 is
  `ios-activation-protocol-notes`, and its conclusion is that layer 6 is blocked.

The realistic routes are ownership-based: the Apple ID holder removes the device from Find My, or
Apple Support removes Activation Lock against proof of purchase. Everything else on the market for
"A14 / iOS 27 server unlock" is a scam, a GSX insider with no lawful access to your device, or a
tool that will take your money and leave the phone locked.

---

## 1. First triage: which lock are you looking at?

| Screen | Meaning | Route |
|---|---|---|
| "iPhone Locked to Owner", masked Apple ID (`<owner-apple-id>`) | Activation Lock is armed in the SEP and on Apple's server | Owner or proof of purchase only |
| Hello screen, no owner prompt, asks for Wi-Fi/SIM | Plain activation, no Find My lock | Setup Assistant, or iActivator if Setup is broken |
| "Activation Lock" after restore | Same as row 1 | Same as row 1 |

If the device shows the previous owner's masked Apple ID, no local tool changes that. The lock is
recorded server-side against the device serial/IMEI and enforced locally by the SEP.

---

## 2. What iOS 27.2.1 actually validates

`ios-activation-protocol-notes/docs/validation-layers.md` is a live-device study of an A16 on
27.2.1 and documents six layers between `Unactivated` and the home screen:

| # | Layer | Barrier | Status in the study |
|---|---|---|---|
| 1 | Service surface (`lockdownd`) | only a small service set is exposed while unactivated | reachable |
| 2 | `Options` gate | logic flags on `handleActivationInfo` | bypassed |
| 3 | `ActivationRandomness` | per-session UUID, single submission | solved (extracted from `CreateTunnel1ActivationInfoRequest`) |
| 4 | Certificate chain | RSA-2048 / PKCS#1 v1.5; trust anchor not enforced with `UseEnhancedValidation:false` | passed with a self-signed cert |
| 5 | Record structure | `AccountToken` + `AccountTokenXML` + signature + fields | solved |
| 6 | **Baseband ticket** | Apple-signed `BasebandActivationTicketVersion V2`, bound to IMEI/MEID | **blocked** |

The failure ladder ends at:

```
Code=-2 "Failed to validate activation record with factory certificates."
  └─ Code=-1 "Invalid IMEI/MEID."
```

The daemon queries the real baseband state. Setting `HasBaseband=false`,
`ActivationRequiresActivationTicket=false`, or copying `BasebandRequestInfo` into the record does
not change the error. The ticket is a *response* from Apple's `deviceActivation` service and is not
present on the device before activation. Producing it requires either Apple's signature or a
baseband/SEP compromise.

That is why this is not a "record format" problem that a better plist can solve. Layers 2–5 are
open; layer 6 is the wall, and it is cryptographic, not a check that can be skipped with a flag.

---

## 3. Repository-by-repository

### 3.1 ApplePie (`ApplePie-main`) — A12+ "bookassetd" bypass, iOS 16 → 26.1

**Mechanism (from `new_applepie.py`):**

1. `generate_payloads()` (`:999`) builds three stages under `data/staging`:
   - **Stage 1** (`:1030`): a ZIP with `Caches/mimetype` = `application/epub+zip` and a
     `com.apple.MobileGestalt.plist`, renamed `fixedfile` — an EPUB-shaped container.
   - **Stage 2** (`:1047`): `BLDatabaseManager.png` decoded into a SQLite DB, with the
     `KEYOOOOOO` token replaced by the stage-1 URL, renamed `belliloveu.png`.
   - **Stage 3** (`:1059`): `downloads.28.png` decoded into `downloads.28.sqlitedb`, with the
     `https://google.com` asset URL replaced by the stage-2 URL, `GOODKEY` replaced by the
     device's SystemGroup GUID, and the `badfile.plist` URL rewritten to the local server.
2. It serves the tree over `0.0.0.0` on the first free port 8001–8010.
3. It pushes stage 3 into `/Downloads/` over AFC, reboots, waits, copies an
   `iTunesMetadata.plist` into `/Books/`, and reboots twice more (`Hacktivating`, `:1104`).
4. The intended effect is that the Books/asset daemon processes the crafted database, fetches the
   stage-2 "image", then the stage-1 EPUB, and unpacks the MobileGestalt cache — a file-write
   primitive outside the app sandbox that historically let the Setup Assistant come up activated.

**Why it cannot work on 27.2.1:**

- The vector is version-sensitive. The project's own live testing recorded in
  `tr4mpass/26.3-vulnerability.md` shows that on iOS 26.3 a crafted `downloads.28.sqlitedb` and
  `BLDatabaseManager.sqlite` are *written but not processed*. The daemon path that consumed them
  is gone. 27.2.1 is four minor versions later.
- **The support check is not a version gate.** `is_device_supported()` (`:887`) returns true if
  `_resolve_gestalt()` finds *any* plist for the product type. `iPhone13,2` (iPhone 12) ships only
  a generic dump (`data/Maker/iPhone13-2/com.apple.MobileGestalt.plist`), so the function returns
  true on any iOS version. `_resolve_gestalt()` (`:844`) then falls back to the "nearest version"
  dump. On 27.2.1 the UI will say **"iOS Version: 27.2.1, Supported"**, run the full pipeline, and
  reboot the phone three times for nothing.
- The upstream data still contains the old third-party payload host (`194.99.21.156`) inside
  `downloads.28.png`; ApplePie patches it and refuses to build if it survives (`:1074`), but the
  original R1nderPest client fetches from that host at runtime.
- Requirements: Windows, iTunes, 3uTools, a firewall rule, and a LAN reachable from the phone.

**Verdict:** historically interesting, currently dead on this device. Running it will not activate
the phone; it will only cost time and reboots.

### 3.2 tr4mpass (`tr4mpass-main`) — C99, Path A checkm8 + "Path B session"

**Path A** is checkm8 + ramdisk + SSH for A5–A11. The iPhone 12 is A14; the BootROM bug does not
exist there. Nothing in `src/exploit/` applies.

**Path B** (the A12+ claim) is the one to inspect closely:

- `src/bypass/path_b_identity.c` header: *"V1 uses correct transfer structure; exact SRAM write
  offsets are TODO (hardware testing)."* It appends `" PWND:[checkm8]"` to a serial string and
  writes it as an iBoot environment variable in recovery mode. The A12+ BootROM rejects the
  descriptor write (`LIBUSB_ERROR_PIPE`), and the activation stack reads the serial from
  DeviceTree/syscfg, not from a recovery-mode env var that does not survive a reboot.
- `src/activation/record.c` header: SEP-bound fields (`FairPlayKeyData`, `RKCData`, `SepNonce`)
  are *"unavailable without an SEP compromise"* and fall back to empty placeholders.
- `src/activation/session_online.c` posts the plist to `albert.apple.com/deviceservices/drmHandshake`
  and `deviceActivation`. Measured on this phone (2026-12-07, `lab/tools/albert_probe.py`): the
  handshake *succeeds* (HTTP 200, real `FDRBlob`/`serverKP`) and the randomness *is* issued in
  stage 3. Apple withholds the activation record at stage 4 and returns a 43 KB
  `application/x-buddyml` Setup Assistant document instead. The refusal is in Apple's decision,
  not in a client-side check — which is why no local record builder can fix it.
- `26.3-vulnerability.md` (the project's own testing) documents that iOS 26.2+ removed the factory
  activation commands (`CreateFactoryActivationInfoRequest`, `FactoryActivateRequest`, etc.) that
  the paid "checkm8.info"/iRemove-style services relied on, and that only six commands remain.
- `ios-activation-protocol-notes/docs/negative-results.md` independently dismantles Path B:
  the marker is a *tool* convention, not something `mobileactivationd` consults; the channel is
  wrong; the author's own comment admits the descriptor write is rejected.

**Verdict:** Path B is a scaffold with TODO hardware offsets and a record builder that cannot
satisfy layer 6. It also aborts deterministically before it can run: `path_b.c:110` closes the DFU
handle and sets `dev->usb = NULL`, then step 2 calls the identity helper, which returns `-1` when
`dev->usb` is NULL (`path_b_identity.c:336-339`). `path_b_execute` therefore returns `-1` at
`path_b.c:416-417` on every run, at step 2 of 10. The README's supported-device table is
aspirational, not measured.

### 3.3 iActivator (`iActivator-main`) — activation/setup automation, *not* a bypass

The README is explicit: it does not bypass Activation Lock. It uses pymobiledevice3 to talk to
Apple's activation service, set locale, skip Setup Assistant via a cloud configuration
(supervision keybag optional), install a Wi-Fi profile, run health checks, and support owner Apple
ID sign-in on a locked device.

If you know the Apple ID and password, this is the closest thing here to a working software path —
but so is the normal Setup Assistant. If you do not know the credentials, it cannot help.

### 3.4 iCloud-bypass-via-USB (`iCloud-bypass-via-USB-master`) — checkra1n + SSH

`bypass.py` starts a usbmux relay from `localhost:2222` to device port 44, SSHes in as
`root`/`alpine`, renames `/Applications/Setup.app` to `.bak`, runs `uicache -a`, and kills
SpringBoard. This depends on checkra1n, which supports A11 and older. It cannot boot or jailbreak
an A14 on 27.2.1. The hardcoded `root`/`alpine` credentials are also a bad practice worth noting
if the script is ever adapted.

### 3.5 appleservices (`appleservices-family-private-master`) — Apple ID / iCloud account client

Go implementation of GSA/SRP login, anisette headers, trusted-device/SMS 2FA, iCloud token
exchange, APS push, Hide My Email, iCloud+ purchase, and a loopback dashboard. It is account
automation, not device activation. It cannot remove Activation Lock without the account
credentials and a valid 2FA approval. Its `docs/trusted-device.md` describes a real test where the
local Windows module generated a trusted-device code; that is account-level access, not a bypass.

### 3.6 ios-activation-protocol-notes (`ios-activation-protocol-notes-main`) — the reference

Live A16 / 27.2.1 research: the six layers, the exact error ladder, the `Options` behavior, the
randomness extraction, the accepted record structure, and the baseband wall. It also debunks two
circulated A12+ claims (`A16-FuseBypass` and tr4mpass Path B) with source-level and on-device
evidence. This is the most valuable repository in the workspace and the correct starting point for
any further research.

### 3.7 R1nderPest (`R1nderPest-main123`) — ApplePie's predecessor

A PyQt5 client for the same bookassetd vector, pointed at `http://194.99.21.156:8001//get2.php`
(`new_r1nderpest.py:60`). It sends the device's product type, serial, GUID and iOS version to that
third-party host and receives three stage URLs.

The service is alive but it is a **template engine, not a generator**: `ver=27.2.1` returns HTTP
500 `Plist not found`, and for `26.1` the stage-1 `MobileGestalt.plist` is byte-identical between
two different serial/GUID pairs (`sha256 4ab52842…`). The served cache targets an iOS 26.1
(`iBoot-13822.42.2`), US-region (`LL/A`, model `A2403`) unit. Its exploit chain is two hops —
`itunesstored` writes the Books `BLDatabaseManager`, `bookassetd` unpacks the EPUB into the
MobileGestalt cache — and it needs three host-side AFC writes. All three were measured on this
phone on 2026-12-07: `/Downloads`, `/Books` and `/iTunes_Control/iTunes` create the file, then
terminate on content write, leaving 0 bytes (`__AFCActivationStateAllowsOperationOnPath`,
`0xE800400A`). The chain cannot land a single byte.

It is older, less maintained, and has the same dead vector. Do not run it on a device you care
about; it also leaks identifiers to a host you do not control. Full teardown:
`docs/10-layer6-teardown.md`; field-by-field verification: `docs/11-six-write-chain.md`.

### 3.8 iOS-Activate-master (`iOS-Activate-master`) — 2011 Spirit offshoot, dead at the service gate

Luke Young's 2011 activator. It opens `com.apple.mobilebackup`, sends a restore request, and
writes a 112-byte, four-key `com.apple.purplebuddy.plist` (`SetupDone=true`, `Language=en`,
`Locale=en_US`, `GuessedCountry=US`) into `HomeDomain` (`Activate.c:108-254`). Its README already
admits that "the device is refusing lockdown connections in the activate mode".

Measured on 24B156: `com.apple.mobilebackup` and `com.apple.mobilebackup2` both return
`InvalidService` on the hello session (`lab/snapshots/ld-services-20261210-224050.json`), so the
restore message cannot be sent. Even if it could, `SetupDone` is a Setup Assistant progress bit,
not the activation gate: the real domain reads `False` and `SetValue` returns `SetProhibited`
(`docs/12`, App. F), and the FMIP record is server-side. Dead, and the write stage would not
clear Activation Lock anyway.

### 3.9 Legacy-iOS-Kit (`Legacy-iOS-Kit-main`) — a recovery toolkit below this device

Restore/SSH-ramdisk toolkit for legacy hardware. README: "all 32-bit iOS devices, and some
64-bit devices (A7-A13)"; the iPhone 12 is A14, so it is outside the matrix, and the tool runs
only on Linux/macOS. Its activation features are not a bypass either: `--activation-records`
dumps/stitches records for A5/A6-class **already-activated** devices (`restore.sh:1886`), with
the unactivated branch gated to 32-bit (`restore.sh:8940`), and "Attempt Activation" drives
`ideviceactivation`, i.e. Apple's servers with the owner's credentials.

It is the right tool for a checkm8-era device you own; it contributes nothing to an A14.

---

## 4. Why no software-only path exists on A12+

1. **BootROM:** checkm8 is fixed from A12. There is no public iBoot/SEP exploit for A14 on 27.2.1.
2. **SEP:** the lock state and the keys that attest activation live in the Secure Enclave. A
   userland or kernel compromise of iOS does not give you the SEP's signing key.
3. **Baseband:** the V2 ticket is signed by Apple and bound to the device's IMEI/MEID. It does not
   exist on the device before activation, and it cannot be generated locally.
4. **Server:** for a locked device, `drmHandshake`/`deviceActivation` return the iCloud login page
   (`buddyml`), and the randomness is single-shot. There is no "activation record" to download.
5. **The 2026 CVEs you listed** are patched in 27.2.1 and, even unpatched, a kernel bug is not an
   activation bypass. This was checked against NVD, CISA KEV, GitHub advisories, and Apple's
   security pages: 11 CVEs, all fixed on this build, including three KEV entries. See
   `docs/09-ios27-advisory-landscape.md`. Even an unpatched one would need a chain that reaches
   the SEP or Apple's signing service — a multi-bug exploit, not a repo you clone.

A real bypass would require one of:

- an SEP compromise that can forge/attest an activation state, or
- Apple's activation signing oracle (i.e., Apple's own service accepting the device), or
- a valid baseband ticket for that IMEI.

None of those is available in these repositories, and none is sold legitimately on Telegram.

---

## 5. What actually gets the phone working

### A. You know the Apple ID and password

1. On another device or at `icloud.com`, open **Find My → Devices**, select the iPhone, and choose
   **Remove from Account** (or erase the device). This clears Activation Lock server-side.
2. Restore/erase the iPhone and complete Setup. If 2FA is on, approve the sign-in on a trusted
   device.

### B. You know the account email but lost the password

Use `iforgot.apple.com` account recovery. It can take days and may require a trusted phone number
or device. There is no shortcut that preserves the account.

### C. You have proof of purchase but no account access

This is the supported route for an A12+ device on a current iOS:

1. Gather the original receipt/invoice (must show the device serial or IMEI), the box, and any
   carrier contract.
2. Contact Apple Support and request **Activation Lock removal**. Apple verifies ownership and
   whitelists the device; then you erase and activate it.
3. If a carrier sold it, ask the carrier to confirm ownership in the request.

Apple's own page: `https://support.apple.com/icloud/activation-lock` (the "Contact Apple Support"
path). This is the only method that works against the server-side lock.

### D. Second-hand purchase, seller unresponsive

Ask the seller to remove it from Find My remotely — they can do it from any browser without the
phone. If they refuse, return it or open a dispute. Do not pay for "server unlock" services; for
A14/27.2.1 they either take the money and fail, or use an insider GSX lookup that is unlawful and
does not transfer to you.

### E. No proof, no seller, no account

The device is effectively parts. CPU/NAND/SEP pairing makes board swaps unreliable on A12+, and
"NAND bypass" claims for these models are not real. Do not destroy a working phone chasing them.

---

## 6. If you want to continue the research (on a test device)

1. **Do not experiment on the only phone you have.** Use a donor/test device that is already
   locked and expendable.
2. **Instrument before exploiting.** With pymobiledevice3, enumerate the unactivated service
   surface, call `GetActivationStateRequest`, `CreateTunnel1SessionInfoRequest`, and
   `CreateTunnel1ActivationInfoRequest`, and capture syslog. Reproduce the six-layer ladder from
   `validation-layers.md`. That is the actual state of the art on 27.2.1.
3. **Study the open problems, not the dead tools:** the WebSheet/captive-portal JavaScript
   execution documented in `26.3-vulnerability.md` (sandboxed, but a real foothold), SEP debug
   interfaces, and the baseband ticket oracle. None has a public chain.
4. **Treat claims as hypotheses.** The negative-results document is a good model: demand a
   reproducible command sequence and a live error string, not a supported-device table.
5. **Opsec:** these tools handle UDID/serial/IMEI. R1nderPest sends them to a third-party VPS;
   ApplePie's old data embedded that VPS. Prefer the local-only forks, audit the payloads, and do
   not run unsigned binaries from unknown repos.

---

## 7. Source map

| Path | What it is |
|---|---|
| `ApplePie-main/.../new_applepie.py` | bookassetd three-stage payload + AFC/reboot pipeline |
| `ApplePie-main/.../CLAUDE.md` | detailed audit and history of ApplePie |
| `tr4mpass-main/.../src/bypass/path_b_identity.c` | unfinished A12+ serial-env step |
| `tr4mpass-main/.../src/activation/record.c` | record builder; SEP fields unavailable |
| `tr4mpass-main/.../src/activation/session_online.c` | Albert drmHandshake/deviceActivation |
| `tr4mpass-main/.../26.3-vulnerability.md` | live 26.3 test matrix; factory commands removed |
| `ios-activation-protocol-notes-main/.../docs/validation-layers.md` | six layers on 27.2.1 |
| `ios-activation-protocol-notes-main/.../docs/negative-results.md` | debunks A16-FuseBypass and Path B |
| `iActivator-main/.../iactivator/core.py` | Apple-server activation, setup skip, owner sign-in |
| `iCloud-bypass-via-USB-master/.../bypass.py` | checkra1n + SSH Setup.app rename (A11-) |
| `appleservices-family-private-master/.../gsa/` | SRP/anisette/2FA Apple ID client |

---

## 8. Recommendation

For this phone: stop looking for a tool. Use the owner account or Apple Support with proof of
purchase. That is the only path that ends with a usable, permanently unlocked device.

For the research: keep `ios-activation-protocol-notes` as the baseline, reproduce its 27.2.1
measurements on a test unit, and treat every "A12+ bypass" repo as unverified until it shows a
layer-6 ticket or a SEP primitive.

---

## Addendum — 2026-12-07 evening: opcode matrix, command surface, parser corpus

Three live probes closed the remaining pre-activation questions. Full plan and scoring:
`docs/12-ios27-chain-plan.md`. Evidence: `lab/snapshots/afc-gate-20261207-185315.json`,
`lab/snapshots/ma-command-20261207-185313.json`,
`lab/snapshots/ma-parser-20261207-185846.json`.

### AFC: the gate is the write handler, and there is no second write path

45 opcode cases across `com.apple.afc` and `com.apple.crashreportcopymobile`:

- `SET_FILE_TIME` returns `0` — metadata writes are allowed. The gate is **operation-specific**,
  not path-specific.
- `FILE_WRITE`, `FILE_WRITE_OFFSET`, `FILE_SET_SIZE` all return status `1` and kill the connection.
- `WRITE_FILE`, `WRITE_PART`, `WRITE_FILE_ATOM` return `15` OP_NOT_SUPPORTED; the legacy write
  paths do not exist.
- `TRUNCATE`, `RENAME_PATH`, `MAKE_DIR`, `REMOVE_PATH` return `10` PERM_DENIED; `MAKE_LINK`
  returns `15`.
- `/Downloads/..` reaches the Media root; `/Downloads/../..` returns `7` INVALID_ARG. Root escape
  is clamped by vnode normalization.
- Both AFC servers behave identically.

So ApplePie/R1nderPest are blocked at the first write on every opcode, not just on the paths they
happen to use.

### mobileactivationd: two more valid commands, exact type contracts

The 28-name sweep found `CreateTunnel1ActivationInfoRequest` and `CreateActivationInfoRequest` in
addition to the five already known. Both parse and fail only because the request lacks the real
`drmHandshake` response — they are the modern session flow, not unknown commands.

- `HandleActivationInfoRequest` requires `Value` to be a **dict**. `{}` → `Code=-2`; a dict with
  `ActivationInfo` but no nonce → `Code=-1 "Invalid activation nonce."`; the full record with
  token, XML, signature and randomness → `Code=-2` factory-cert validation, then
  `Code=-1 "Invalid IMEI/MEID."`.
- `HandleActivationInfoWithSessionRequest` requires `Value` to be **raw Data**. A dict is reported
  as "missing required key"; 16 random bytes reach `Failed to extract activation record`
  (`NSCocoaErrorDomain 3840`).

### Parser corpus: no fault

88 mutations of the real 1,352-byte drmHandshake plist (truncation at 12 lengths, header flips,
per-field truncation, type confusion, length-field corruption, key drop/rename), 33 record-parser
cases (15 shapes on each of the two record commands, plus three nesting depths), and deep-nesting
cases. Result: 36 mutations still produced a valid activation-info value;
52 returned the generic `Failed to retrieve activation info`; the daemon answered
`GetActivationStateRequest` after every failure, and syslog contains no `SIGSEGV`/`SIGBUS`/restart
line. A 256-deep plist is rejected at framing (`Failed to receive request from host: 0x00000001`);
1024 never left the client (Python recursion limit).

The only host-controlled pre-activation parser surface is hardened. No local chain exists on this
build; Chain A (daemon RCE) remains the sole local research target and is unproven. The device
stayed `Unactivated` through all probes.

---

## Addendum — 2026-12-10/11: tunnel, setup prefs, live UI, and three more repos

Full detail: `docs/12-ios27-chain-plan.md`, Appendices E–H. Evidence:
`lab/snapshots/rsd-sweep-20261210-215228.json`, `lab/snapshots/rsd-daemon-probe-20261210-220402.json`,
`lab/snapshots/setup-*-20261210-22*.json`, `lab/snapshots/ld-services-20261210-224050.json`,
`lab/logs/syslog-20261210-223129.jsonl`.

### RSD tunnel: protocol parity, not a bypass

The userspace RSD tunnel (no Developer Mode) exposes 62 services: 18 `ALLOWED`, 23
`ServiceProhibited`, 19 with no check-in reply. `*.shim.remote` aliases are not a bypass — each one
starts the underlying lockdown service and inherits `ServiceProhibited`; `springboardservices`,
`installation_proxy`, `house_arrest`, `file_relay`, `misagent`, `mobilebackup2`, `pcapd` and
`commcenter` all stay refused. The daemons that are not behind that gate (`mobileactivationd`,
`diagnostics_relay`, `preboardservice_v2`, `mobile_image_mounter`, `notification_proxy`, AFC,
crashreport, syslog) answer with **one command per connection**: `GetActivationStateRequest`
returns `Unactivated`, `CreateTunnel1SessionInfoRequest` returns CollectionBlob/Handshake/
UniqueDeviceID, unknown names return `Received unknown command`, preboard collapses every request
to `{'Error': True, 'Version': 2}`, and `LookupImage` is empty. No state changed.

### Setup prefs and notifications: read-only, and not the dismissal signal

`com.apple.purplebuddy:SetupDone` reads `False`; `SetValue` returns `SetProhibited`. The
capitalised `com.apple.PurpleBuddy` alias accepts the write and echoes it, but the real domain
stays `False` — the alias is a write that goes nowhere. Posting
`com.apple.purplebuddy.setupdone` / `.setupexited` produces no reaction, while the control
`com.apple.mobile.lockdown.activation_state` immediately logs `isActivated = 0`, so the channel
works and the null result is real.

### The "iPhone Locked to Owner" screen is CoverSheet, and CC/NC are policy-denied

`findmydeviced` (pid 188) resolves `FindMyDevice.framework/<lang>.lproj/Localizable.strings` and
loads `FM_ACTIVATION_LOCK_ENABLED_IPHONE_TEXT` for 30+ locales at 22:33:23.16; the English result
is `iPhone Locked To Owner` (German, Urdu, Hebrew, etc. also present). The ZStack shows why this
pane is not a Setup page:

```
22:33:23.198 update(CoverSheet): CoverSheet ownsHomeGesture; suppressedBundles: purplebuddy->(none); suppressedScenes: 1->0
22:33:23.230 purplebuddy-default: foreground = NO, underLock = YES (policy: Enforce)
```

While it is up, Control Center is refused in the gesture arbiter, six times per capture:
`Not allowing gesture because lockscreen suppresses CC.` / `Control Center isn't allowed at this
time.` / `the Control Center gesture isn't allowed at all.` The top-left pull is refused on the
same `system gestures aren't allowed` gate (17 lines); there is no NC-specific string. This is not
AssistiveTouch: no accessibility participant is in the stack between 22:33:17.549 and 22:33:57.740,
and BackBoard logs `Assuming system gestures are possible` immediately before the denial.

The only gesture that works on the pane is the cover-sheet dismiss (bottom edge), and it returns
to Setup Assistant, not the home screen: `Dismiss Gesture recognizer Should End dismissed` (22:33:47.292),
`relinquishing home gesture ownership`, then `purplebuddy-default: foreground = YES, underLock = NO`.
`HomeScreen` stays `BG` in every block; the home path remains `suppressedBundles: purplebuddy`.
SOS → X lands on the same cover sheet (operator-observed; the lock-button route measured here
converges on the identical state).

### Repos triaged this pass

- **iOS-Activate-master** — 2011 MobileBackup restore of a four-key `SetupDone` plist. On 24B156
  `com.apple.mobilebackup` and `mobilebackup2` return `InvalidService` on the hello session, so
  the restore never starts; the prefs flag is not the gate and the record is server-side. Dead.
- **iCloud-bypass-via-USB** — checkra1n + SSH + `mv Setup.app`; no checkra1n for A14, no SSH
  pre-activation, and the write is a sealed-rootfs deletion that is out of scope here. Unchanged
  verdict from §3.4.
- **Legacy-iOS-Kit** — device matrix stops at A13; activation-records path is A5/A6 and needs an
  already-activated device; "Attempt Activation" is Apple's server path. Not applicable.

### Bottom line

Unchanged. The live UI study confirms the wall is the activation record and the FMIP lock state,
not a missing gesture, a missing prefs key, or a reachable service. On A14 / 27.2.1 the only
routes remain the owner's Apple ID, Apple Support with proof of purchase, or the carrier.

---

## Addendum — 2026-12-12: six more repos, preboard over USB, corrected surface

Full detail: `docs/12-ios27-chain-plan.md` Appendix I. Evidence:
`lab/snapshots/ld-startservice-matrix-20261212-100430.json`,
`ld-startservice-extra-20261212-100459.json`, `ld-preboard-20261212-100242.json`,
`preboard-create-20261212-094956.json`, `preboard-create-usb-20261212-100338.json`,
`preboard-corpus-20261212-100837.json`, `insecure-notify-20261212-100626.json`,
`analysis/dsc_hotd0g_hits2.txt`, `analysis/dsc_hotd0g_extra.txt`.

### The six repos are dead or account-side

- **hotd0g** — a genuine sandbox escape (`siriactionsd` `resolveBookmarkData:` /
  `PhotosFileProvider` traversal, iOS 15.0–27.3 RC) that needs a running app to host the XPC
  call. Pre-activation there is no app, `installation_proxy` is `InvalidService`, and
  `com.apple.siri.VoiceShortcuts.xpc` is in neither measured surface. 24B156's DSC still
  contains the selectors (`resolveBookmarkData` ×8, `allowFileBookmarksAccess` ×1,
  `VCVoiceShortcutManagerAccessWrapper` ×23), so the block is reachability; whether 24B156
  still carries the bug is untested and moot without a caller.
- **icloud-bypass-server** — local `albert.apple.com` spoof; its README admits signed
  cert/accounttoken are rejected, matching the L4/L6 measurements.
- **record11** — legacy serial ticket PHP for iPad2,1 / iOS 9.3.5; its README says Apple
  closed iPhone ticket generation in Aug 2025.
- **appbug**, **iDeviceActivator** — an Albert SIM-lock checker and a GTK front end for
  `ideviceactivate`; both are server-side/owner-credential paths.
- **ios-26-activation-research** — claims 31 findings; ships four submission directories,
  no `documentation/`, no captive-portal script. #23 (preboard crash) is falsified below;
  #02 is the known surface; #40/#42 are macOS-only; the rest stop at L4/L6.

### Preboard `CreateStashbag` is recognized and always `Skip`

`com.apple.preboardservice_v2` is startable over USB on 24B156. `CreateStashbag` returns
`{Skip: True, Version: 2}` for every input — no manifest, empty data, 64 zero bytes, ASCII
junk, `ManifestVersion` as string/array/dict, nested plist, binary plist. The nine-case
corpus took 10.03–10.05 s per request carrying a `Manifest` key; the request without the key
returned in 0.05 s; the earlier probes surfaced the wait on later connections (9.05 s on the
third USB request, ~9 s on the second and third RSD requests), so the delay is a
content-independent service-side wait, not parsing cost. Old command names
(`GetStashbag`, `GetInfo`, `ListStashbags`, `NoSuchCommand`) return `{Error: True}` at once.
This corrects the 2026-12-10/11 addendum's line that every preboard request collapses to
`Error: True`: the service has one recognized command, and it refuses at the stashbag step.
The corpus produced no crash — 7,140 syslog lines with no `SIG*`, `EXC_*`, `ReportCrash`,
`panic`, or respawn line. #23 is falsified.

### The service surface is 13, not 8

The corrected StartService matrix (52 names + a 14-name second pass) shows 13 offered
services: the original eight plus `notification_proxy`, `insecure_notification_proxy`,
`os_trace_relay`, `mobile_image_mounter`, and `preboardservice_v2`. The crash-report pair
is offered only without the `mobile.` prefix. `iosdiagnostics.relay` drops the connection
without a frame. `insecure_notification_proxy` registers and accepts posts but relays
nothing and changes no state.

### Bottom line

Unchanged. The corrected surface and the falsified crash claim add no primitive. The wall is
still the Apple-signed baseband ticket (L6) and the Find My record; the only routes remain
the owner's Apple ID, Apple Support with proof of purchase, or the carrier.

## Addendum - 2026-12-14: corpus gate, Setup.app inputs, and the Trust result

### The iOS 27 exploit corpus is app-runtime-only

Every artifact in the new corpus was gated against the live hello state (full table in
`docs/13-ios27-corpus-triage.md`). The result is uniform: F1/AGX (natsuk1), airlift,
`bad_query`/`worse_query`/`evenworse_query`, KAMUI, Filza/WQToolkit, m2scaler,
AVETemporal, CVE-2026-112706 and the rest all need an installed app, an App Group, or a
user client opened by an app. Pre-activation has no app runtime, `installation_proxy`,
`streaming_zip_conduit` and `atc` are `InvalidService`, and no App Group exists. The
sandbox escapes are downstream of a step this state cannot perform. airlift remains the
closest miss and is still closed because its two sync daemons do not start.

### Run state: SpringBoard plus Setup, not Setup alone

The foreground app is Setup Assistant (`com.apple.purplebuddy-default`), but SpringBoard
is running and owns the cover-sheet stack. The Locked-to-Owner pane is a CoverSheet above
Setup; the home path stays suppressed by `purplebuddy`. There is no `installd` client
surface and no third-party container in this state.

### diagnostics_relay has no mode entry

Twelve plausible mode/app-launch names (`GetUserInterfaceStatus`, `GetMode`,
`DiagnosticsMode`, `EnterDiagnosticsMode`, `ExitDiagnosticsMode`, `Enter`, `Exit`, `Run`,
`ProcessList`, `GetProcessList`, `LaunchApplication:`, `OpenApplication:`) all returned
`UnknownRequest` with the read-only `MobileGestalt` request succeeding before and after
(`lab/snapshots/diag-mode-20261214-110559.json`). No `InDiagnosticsMode` key, no new
process. This closes the last service-side candidate for a second app runtime.

### Setup.app's local inputs are closed

The `FMIPLockChallenge` and `FMIPLockPasscode` names are object-model page names in the
activation RemoteUI flow (`0x100083c84`, `0x10008384c`), so the pane's dismissal and
credential check are the activation server's, not a local boolean. Demo/early-exit flags
come from `DeviceConfigurationFlags` in the signed activation record
(`0x10004dbdc`, `0x10004dd78`, `0x10004de38`). The debug restore-state file is real
(`+[BuddyRestoreState _debugRestoreStateFileURL]` at `0x100030900`,
`_loadDebugRestoreStateFileIfNeededIntoPreferences:` at `0x100030bdc`) but reads
`DebugRestoreStateFile` from Setup's own preferences, which the host cannot write; the key
is absent on this unit, and `SetupState` is `WaitForActivation`. There is no default path.

### Trust pairing does not widen the surface

The operator accepted "Trust This Computer" on 2026-12-14. The host is now paired
(`paired=True`), and the measurement is unchanged: 13/25 services (same names),
`installation_proxy`/`house_arrest`/`streaming_zip_conduit`/`atc` still `InvalidService`,
AFC still rooted at `/var/mobile/Media` with `/var/mobile/Library/Preferences`
unreachable, `ActivationState=Unactivated`, `BrickState=true`. Trust changes host
authentication, not the activation-state allow-list. The post-trust daemon probes match the
pre-trust runs: same 7 recognized `mobileactivationd` commands (only `NSError` pointer
values differ) and the same ten-case Options matrix result (nine signature failures, one
missing-token-XML).

### FactoryActivation returns a device-signed blob without a session

The dispatcher reads top-level `Options` at `0x1002e5944` but consumes only one key:
`Options[FactoryActivation]` (`0x1002e598c`, `boolValue` at `0x1002e59e4`). In the
`CreateActivationInfoRequest` / `CreateTunnel1ActivationInfoRequest` branches the bool
selects `createActivationInfoWithCompletionBlock:` (`0x1002e5b94`) instead of the
`Value`/`MissingActivationRecord` path. Live on 24B156, adding
`Options={FactoryActivation:1}` changes both commands from
`Failed to retrieve activation info. ... Failed to establish session.` to a `Value`:
`ActivationInfoComplete=true`, `ActivationInfoXML` 2969 B, `FairPlayCertChain` 2812 B,
`FairPlaySignature` 128 B, with no tunnel, DRM handshake, or network. State stays
`Unactivated`/`BrickState=true`.

The signature is a real device attestation: RSA-1024 PKCS#1 v1.5 / SHA-1 over the exact
XML, verified by the device FairPlay leaf, chain `iPhone -> Apple FairPlay CA -> Apple Root
CA`. Submitting the blob as the activation record reaches the factory-certificate path and
`Failed to verify account token signature.` on the first submission (fresh nonce); later
submissions return `Invalid activation nonce.` The verifier does not use the supplied
FairPlay leaf as the token key. The host Options matrix is dead for a structural reason:
`handleActivationInfo:withCompletionBlock:` (`0x10032cdc4`) allocates a fresh options dict,
sets `UseFactoryCertificates=kCFBooleanTrue` (`0x10032d018`), adds the session nonce, and
calls `_handle_activate` (`0x1002fce30`), which merges only that dict
(`addEntriesFromDictionary:` `0x10034f780`). Host `Options` never enters it.

The "dispatch table" at `0x100437dd0` is not a table. That address and the qwords
at `0x100420380`/`0x100420390`/`0x1004203b0` are inside `LC_SYMTAB`; entry
`[10032]` at file offset `0x437dc8` is the `nlist_64` for `_handle_activate`, and
its neighbours are `_handle_deactivate`, `_handle_recert` and `_handle_unbrick` in
symbol order. The only dispatcher slot is `0x1003d1560` ->
`HandleActivationInfoRequest`.

The dispatcher references exactly seven commands (`CreateActivationInfoRequest`,
`CreateTunnel1ActivationInfoRequest`, `HandleActivationInfoRequest`,
`HandleActivationInfoWithSessionRequest`, `CreateTunnel1SessionInfoRequest`,
`GetActivationStateRequest`, `DeactivateRequest`) and the live 28-name sweep
recognized the same seven. The record verifier's root is the embedded
`_iPhoneActivationPEM`: one expired 2014 certificate (`CN=Apple iPhone
Activation`, RSA-1024, issuer `Apple iPhone Certification Authority`). It is
loaded by `_copyRootCertificate` and used by
`_verify_activation_record_certificates`; the device FairPlay chain does not
anchor there, which is why the factory blob fails at the record-certificate
check. The binary contains no private key for that anchor.

### Bottom line

Unchanged, and now with the local input surface enumerated: server page, server record,
absent preference, no mode command, no trust effect. The factory-activation path is a new
reachability primitive (device-signed activation info without a session) but not a skip.
A durable unlock still requires the owner's Find My removal or a memory-safety bug in one
of the 13 reachable daemons' host-facing parsers (least covered: `afcd` path
canonicalization; highest value: `mobileactivationd`). No crash or parser bug in this pass.
