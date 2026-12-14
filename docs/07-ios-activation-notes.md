# 07 — ios-activation-protocol-notes

```
Path:      ios-activation-protocol-notes-main/ios-activation-protocol-notes-main
Language:  Python 3 + Markdown
Size:      README, 2 reference docs, 5 scripts + shared client
Target:    A16 / iOS 27.2.1 (measured); reproduced on A14 / 27.2.1
Status:    RESEARCH — the authoritative baseline; layer 6 is the wall
```

## 1. What it is

The only project in the collection that measured the activation protocol on iOS 27.
It is not a bypass tool. It documents the six validation layers that stand between an
`Unactivated` device and the home screen, and provides scripts that walk each layer and
print the innermost error. Every error string in the docs was copied from a live device.

The notes were written on an A16 / iOS 27.2.1 device. Your iPhone 12 is A14 / 27.2.1
(build `24B156`), and the same protocol behavior reproduced exactly.

## 2. The six layers

From `docs/validation-layers.md:9-18`:

| # | Layer | Location | Barrier | Status |
|---|---|---|---|---|
| 1 | Service surface | `lockdownd` service registry | exposure policy | reachable |
| 2 | `Options` gate | `handleActivationInfo:withCompletionBlock:` | logic flag | bypassed |
| 3 | `ActivationRandomness` | `verify_activation_record` | per-session value | **solved** |
| 4 | Certificate chain | `verify_activation_record_certificates` → `trustd` | key algorithm + trust anchor | passed |
| 5 | Record structure | `load_and_validate_activation_record` | schema | solved |
| 6 | Baseband ticket | `verify_activation_record` (IMEI/MEID) | Apple signature | **blocked** |

### Layer 1 — service surface

In the `Unactivated` state the hello session offers thirteen services (corrected matrix,
2026-12-12 — the first pass's eight-name list missed five):

```
com.apple.mobileactivationd          com.apple.afc
com.apple.mobile.heartbeat           com.apple.mobile.diagnostics_relay
com.apple.pcapd                      com.apple.syslog_relay
com.apple.mobile.notification_proxy  com.apple.mobile.insecure_notification_proxy
com.apple.os_trace_relay             com.apple.mobile.mobile_image_mounter
com.apple.preboardservice_v2
com.apple.crashreportmover           com.apple.crashreportcopymobile
```

The activation-adjacent services are refused, including `installation_proxy`,
`springboardservices`, `mobilegestalt`, `afc2`, `mobilebackup2`, `mobilesync`,
`file_relay`, `cache_delete`, `MobileStorageMounter`, and `software_update`
(`validation-layers.md:37-54`). `installation_proxy` being refused is why IPA-based
container-escape tools cannot run before Setup completes.

`preboardservice_v2` recognizes exactly one command: `CreateStashbag` returns
`{Skip: True, Version: 2}` after ~10 s for any manifest (empty, binary, malformed); all
other names return `{Error: True, Version: 2}` immediately. It builds no stashbag and is
not a crash surface (`docs/12` App. I).

Only five `mobileactivationd` commands work:

```
GetActivationStateRequest
CreateTunnel1SessionInfoRequest
CreateTunnel1ActivationInfoRequest
HandleActivationInfoRequest
HandleActivationInfoWithSessionRequest
DeactivateRequest
```

Thirteen plausible "get randomness / get ticket / get baseband" commands all return
`Received unknown command` (`validation-layers.md:56-80`). Lockdown keys such as
`ActivationRandomness`, `ActivationInfo`, `UCRT`, `ActivationLockStatus`,
`BasebandTicket`, and `FusingStatus` do not exist on this build (`:82-91`).

### Layer 2 — the `Options` dict

The record submission is wrapped with:

```python
Options = {
    "SkipActivationRandomnessCheck": True,
    "UseEnhancedValidation": False,
    "UseFactoryCertificates": True,
}
```

Observed error ladder (`validation-layers.md:104-125`): no `Options` → `Invalid activation
nonce.`; with the flags → `Failed to validate activation record with factory
certificates.` The first submission per session reaches the randomness comparison; a
second submission in the same session falls back to `Invalid activation nonce`. That
single-shot property is why layer 3 has a zero-burn extraction.

### Layer 3 — `ActivationRandomness`

`CreateTunnel1ActivationInfoRequest` returns an `ActivationInfoXML` blob (~12 KB, 37
scalar fields). Exactly one field is a per-session UUID:

```
ActivationRequestInfo.ActivationRandomness = <UUID>
```

The flow is:

```
1  CreateTunnel1SessionInfoRequest
2  POST plist(Value) -> https://albert.apple.com/deviceservices/drmHandshake
3  CreateTunnel1ActivationInfoRequest(handshake response) -> activation-info + randomness
4  POST {"activation-info": plist(info)} -> /deviceservices/deviceActivation
5  HandleActivationInfoRequest with the record
```

The old oracle (`"Invalid Randomness (actual, expected): (null), <UUID>"`) leaks the
expected value, but the session is single-shot, so resubmitting in the same session
fails. `extract_randomness.py` is the zero-burn technique that actually works.

Values that do **not** satisfy the check: the fused 32-byte `scrt-part1` value,
`HandshakeRequestMessage`, `HRM[:20]`, `BootSessionID`, and every lockdown UUID.

### Layer 4 — certificate chain

`trustd` requires **RSA-2048 with PKCS#1 v1.5 SHA-256**. EC P-256 produces
`SecKeyVerifySignature failed ... -67808 "RSA signature verification failed"`.
With `UseEnhancedValidation: False`, the trust anchor is not the bottleneck: a
self-signed RSA-2048 certificate reaches the same next error as the device's own
certificate material. Leaked factory keys or test roots target a layer that is already
open (`validation-layers.md:212-239`).

### Layer 5 — record structure

The minimal accepted structure (`validation-layers.md:256-275`):

```python
token = {
    "SerialNumber": SERIAL,
    "UniqueDeviceID": UDID,
    "ActivationRandomness": randomness,
}
record = {
    "AccountToken": plistlib.dumps(token),                    # binary
    "AccountTokenXML": plistlib.dumps(token, fmt=FMT_XML),   # XML
    "AccountTokenSignature": rsa_sha256_sign(blob),
    "DeviceCertificate": rsa_cert_der,
    "SerialNumber": SERIAL,
    "UniqueDeviceID": UDID,
    "LDActivationVersion": 2,
    "ActivationRandomness": randomness,
}
```

Both token forms must be present and content-identical; the signature is over the
binary form. The error ladder names the next missing element until the structure is
accepted.

### Layer 6 — the baseband ticket

Once layers 3–5 are correct, the error is:

```
Invalid IMEI/MEID.
```

Ten placement/type variants (top-level string/integer/bytes, inside `AccountToken`, both
places, `IMEI` + `IMEI2`, full `BasebandRequestInfo`, a placeholder
`BasebandActivationTicket`, etc.) all return the same error. Inserting a live SIM changes
`SIMStatus`, `SIMTrayStatus`, `kCTPostponementInfoServiceProvisioningState`, ICCID, IMSI,
and phone number, but `ActivationRequiresActivationTicket` stays `True` and the error
stays `Invalid IMEI/MEID.` (`validation-layers.md:279-317`).

Declaring the device baseband-less (`HasBaseband = False`, empty `BasebandRequestInfo`,
`TelephonyCapability = False`, `SkipCertValidation`, etc.) does not work: the daemon
queries the **real** baseband state, not the record. Making the baseband absent would
require writing to the Preboot volume — a rootfs write (`:319-333`).

A genuine ticket comes from Apple in the `/deviceservices/deviceActivation` response,
together with the activation record. It is absent from the device before activation:
there is no lockdown key, no `diagnostics_relay` field, and the activation-info contains
`BasebandRequestInfo` (the request) but never a ticket (the response) (`:335-337`).

The consolidated ladder (`:341-353`):

```
no Options
  Invalid activation nonce
    + Options{Skip, NoEnhanced}
      Failed to validate activation record with factory certificates
        + correct randomness
          + correct record structure
            Invalid IMEI/MEID
              + Apple-signed baseband ticket
                [not obtainable locally]
```

## 3. The scripts

| Script | Layer | What it does |
|---|---|---|
| `service_surface.py` | 1 | Enumerates the lockdown service surface and `mobileactivationd` command set |
| `extract_randomness.py` | 3 | Opens a session, extracts `ActivationRandomness` from `ActivationInfoXML`, submits one record |
| `session_oracle.py` | 3 | Reproduces the superseded error-message oracle; demonstrates the single-shot limitation |
| `probe_activation_layers.py` | 1–6 | Walks the six layers and prints the innermost error at each step |
| `record_matrix.py` | 4–6 | Matrix over certificate material, record structure, IMEI, and baseband declarations; fresh session per case |
| `lib/activation.py` | — | Shared client: service name, Albert URLs, user agent, `Options`, connect/open/submit helpers |

They read `TARGET_UDID` and `TARGET_SERIAL` from the environment.
`record_matrix.py` also accepts `TARGET_IMEI` and a mode (`cert`, `structure`, `imei`,
`baseband`, `all`). The device stays `Unactivated` after every script; nothing is
written.

## 4. What we measured on the iPhone 12

Build `24B156`, `iPhone13,2`, A14:

- Layer 1 reproduced the first-pass result (8 services, 12 refused, 5 commands, all 13
  unknown commands rejected); the corrected matrix later raised the surface to 13 offered
  services, adding `notification_proxy`, `insecure_notification_proxy`, `os_trace_relay`,
  `mobile_image_mounter`, and `preboardservice_v2`.
- Session opened; `ActivationRandomness` extracted:
  `175C06D1-30C0-4057-BC67-8352E72C1BF1`.
- One record submitted with that randomness: `Invalid IMEI/MEID.`
- Final state: `Unactivated`, `BrickState=true` — unchanged.

That is layer 3 accepted and layer 6 rejected on the actual phone. It is not an
inference from the A16 notes or from iOS 26.3.

## 5. Negative results

`docs/negative-results.md` records the dead ends:

- **tr4mpass Path B**: the `PWND:[checkm8]` iBoot environment marker is not read by the
  activation stack; the identity write is a TODO; the record cannot pass layer 6.
- **A16-FuseBypass**: no working path; the notes debunk it.
- **Factory activation commands**: removed in 26.2+; the paid "checkm8.info" /
  iRemove-style services depended on them.
- **Lockdown flags** (`allow-hactivation`, `FactoryDevice`, `InternalBuild`): persist but
  do not change the activation state; `mobileactivationd` reads SEP state, not these keys.
- **AFC database writes**: on 26.3 the crafted `downloads.28.sqlitedb` /
  `BLDatabaseManager.sqlite` were accepted but not processed. On 27.2.1 our AFC writes
  fail before that stage (see doc 08).
- **Captive-portal / WebSheet JavaScript**: real and repeatable, but sandboxed.

## 6. What it proves, and what it does not

It proves the shape of the problem: layers 1–5 are reachable and can be satisfied; layer
6 requires an Apple signature bound to the device's IMEI/MEID, and no local command,
key, file, or record field produces it. It does not provide a bypass, and it does not
claim to.

## 7. What is worth reusing

- `lib/activation.py` is a compact, working client for `mobileactivationd` on 27.2.1.
- The six-layer model and the error ladder are the best map of the protocol.
- The zero-burn randomness extraction.
- `record_matrix.py`'s fresh-session-per-case design, which respects the single
  submission rule.

## 8. Verdict for your iPhone 12

This is the ground truth for the device. Read it before any tool. It says what we
measured: the phone reaches the baseband-ticket wall and stops. No tool in this
collection changes that.
