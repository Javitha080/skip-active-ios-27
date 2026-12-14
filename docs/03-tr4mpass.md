# 03 — tr4mpass

```
Path:      tr4mpass-main/tr4mpass-main
Language:  C99, libusb / libirecovery / libimobiledevice / libplist / OpenSSL / libcurl / libssh2
Size:      ~14.8k LOC across 104 files; 31 .c files in src/
Target:    A5–A11 via checkm8; A12+ via "Path B" (claimed)
Status:    Path A plausible for A5–A11; Path B is a SCAFFOLD that aborts at step 2/10
```

## 1. What it claims

A free, local Activation Lock remover for iPhone 5s through 15 Pro, iOS 12 through 26.1
(`README.md`). Path A uses checkm8 on A5–A11. Path B is described as "identity manipulation +
session activation" for A12 and newer. The README also points to `26.3-vulnerability.md` for
"potential vulnerabilities" on 26.3+.

## 2. The two paths

| | Path A | Path B |
|---|---|---|
| Target | A5–A11 (checkm8) | A12+ |
| Entry | DFU → checkm8 → pwned DFU → ramdisk → jailbreak | DFU → recovery → iBoot env → normal → session |
| Rootfs write | Yes (ramdisk + SSH) | No |
| Activation | Replacement daemon + locally built record | Apple session + record |
| Status | Implemented, hardware-dependent | Scaffold: identity write TODO, record cannot pass layer 6 |

## 3. Architecture

| Directory | Files | Role |
|---|---|---|
| `src/device/` | `usb_dfu.c`, `device.c`, `chip_db.c` | USB DFU discovery, descriptors, CPID/ECID, chip table |
| `src/exploit/` | `checkm8*.c`, `dfu_proto.c`, `payload/` | checkm8 stages: reset, setup (UAF), spray, patch; payload blobs |
| `src/bypass/` | `path_a*.c`, `path_b*.c`, `bypass.c`, `afc_utils.c`, `deletescript.c`, `signal.c` | Module registry, checkm8 pipeline, Path B steps, cleanup |
| `src/activation/` | `activation.c`, `session.c`, `session_online.c`, `record.c`, `signer.c`, `cert_extract.c` | mobileactivationd client, Albert HTTP flow, record builder, RSA signer |
| `src/cli/`, `src/util/` | flags, env, log, plist helpers | CLI and support |
| `tests/` | mocks + unit + integration | Mock libusb/irecovery/ssh2/curl/lockdownd/AFC; Path A/B e2e |
| `start.sh` | — | Installs packages, builds, launches (Linux/WSL/macOS) |

Entry point: `src/main.c:237`. The module registry selects Path A or Path B
(`bypass_select`), with `--force-path-a` / `--force-path-b` overrides.

## 4. Path A — the real checkm8 pipeline

`path_a_execute()` (`src/bypass/path_a.c:105`) runs eight stages:

```
1  checkm8_exploit()          src/exploit/checkm8.c:214
2  checkm8_verify_pwned()     "PWND:" in the USB serial descriptor
3  path_a_load_ramdisk()      boot a ramdisk in pwned DFU
4  path_a_apply_patches()     kernel / boot chain patches
5  replace mobileactivationd  via the ramdisk/SSH path
6  record_build() + activation_submit_record()
7  deletescript cleanup
8  activation_is_activated()  verify
```

`checkm8.c` orchestrates the four Gaster stages (`checkm8_stage_reset`, `_setup`, `_spray`,
`_patch`) and verifies the PWND marker. It shells out to `lsusb` because libusb caches the serial
descriptor before the exploit (`checkm8.c:121-151`), and it has WSL/usbipd reattach workarounds
(`:191-208`). The actual stage code is in `checkm8_stages.c`, `checkm8_payload.c`,
`checkm8_spray.c`, `checkm8_patch.c`, with payload blobs under `src/exploit/payload/`.

This is a genuine checkm8 implementation, but it only applies to chips where the BootROM bug
exists. Your iPhone 12 is A14 (CPID 0x8101); `chip_db` marks it not vulnerable, so Path A cannot
start (`exploit_init` rejects it at `checkm8.c:36-40`).

## 5. Path B — what it actually does

`path_b_execute()` (`src/bypass/path_b.c:398`) is ten steps:

```
1  DFU abort → wait for recovery mode PID 0x1281        (:88)
2  set serial-number env var to "<serial> PWND:[checkm8]" (:161)
3  reboot to normal iOS                                  (:184)
4  detect signal / device                                (:255)
5  CreateTunnel1SessionInfoRequest                       (:283)
6  build the drmHandshake response locally               (:292)
7  CreateTunnel1ActivationInfoRequest                    (:302)
8  record_build_a12 + session_activate                    (:327,335)
9  deletescript                                           (:356)
10 verify activation                                      (:377)
```

### 5.1 Step 2 is unreachable — a deterministic bug

Step 1 closes the DFU handle and clears the pointer:

```c
/* path_b.c:108-111 */
usb_dfu_close(dev->usb);
dev->usb         = NULL;
dev->is_dfu_mode = 0;
```

Step 2 immediately requires that pointer:

```c
/* path_b_identity.c:336-339 */
if (!dev->usb) {
    log_error("[path_b_id] No USB handle for DFU mode");
    return -1;
}
```

`path_b_execute` therefore returns `-1` at `path_b.c:416-417` on every run, before any activation
call. This is not hardware-dependent and not a timing issue.

The tests do not catch it. `tests/integration/test_path_b_e2e.c:19-21` states that the suite does
not drive the module end to end, and `:111` sets `dev.usb = fake_usb_handle()` before calling the
identity helper directly — so the step-1/step-2 interaction is never exercised. The same file says
the expected real-hardware behaviour is "a clean failure at
`mobileactivation_activate_with_session()`" (`:9-10`).

The guard also contradicts its own file: `path_b_identity.c:107-109` documents that recovery mode
(`dev->usb == NULL`) is handled through libirecovery, and the branch at `:200-227` implements it.
The one state step 1 produces is the one state step 2 refuses.

A run therefore prints, in order, and exits:

```
[path_b] === Starting A12+ bypass (Path B) ===
[path_b] Step 1/10: Rebooting device from DFU to recovery mode...
[path_b] DFU abort sent, waiting for recovery mode...
[path_b] Recovery mode detected (Ns)
[path_b] Step 2/10: Manipulating device identity in recovery mode...
[path_b_id] No USB handle for DFU mode
[path_b] Identity manipulation failed
```

`step_reboot_to_recovery` has a second abort path before the marker: if no recovery-mode device
appears within `RECOVERY_WAIT_SECS`, it returns `-1` at `path_b.c:152-153`. Either way the serial
step is never reached.

### 5.2 Even with the guard removed, the write is inert

The recovery branch would run `irecv_setenv(client, "serial-number", "<serial> PWND:[checkm8]")`
(`:281`) and `irecv_saveenv` (`:290`). iBoot may accept it. But the serial activation uses is
fused in the SEP and read from hardware; an iBoot environment variable does not change it, is not
read by `lockdownd` or `mobileactivationd`, and does not survive the reboot in step 3. The comment
at `:236` ("visible to mobileactivationd") is false.

### 5.3 Step 6 never contacts Apple

Despite the name, `session_drm_handshake()` does not perform the online handshake:

```c
/* session.c:194 */
*handshake_response = build_offline_handshake(dev, session_info);
```

It emits a plist with an empty `FDRBlob` and an empty `SUInfo`, echoing the device's
`HandshakeRequestMessage`. The source states its dependency:

```
session.c:16-18   Stages 2, 4: construct responses locally (no apple.com calls).
                  Requires prior jailbreak (Path A) or identity manipulation (Path B)
                  so mobileactivationd accepts locally-crafted responses.
session.c:82      Offline: construct locally -- patched mobileactivationd accepts it.
session.c:101     FDRBlob: empty in offline mode -- patched daemon skips FDR check
```

"Patched `mobileactivationd`" is the entire trick. On a signed A12+ device, replacing that daemon
needs a persistent rootfs write, which needs a boot-chain or kernel compromise. Fixing the step-2
bug only moves the failure to step 7, where the real daemon rejects the fabricated handshake.

### 5.4 The record and the signer

`record.c` sets the SEP-bound fields to empty blobs, with the reason in the comment:

```c
FairPlayKeyData  -- BLOCKED: requires SEP-level access.   /* :158-162 */
RKCData          -- BLOCKED: requires SEP-level access.   /* :219-223 */
SepNonce         -- BLOCKED: requires SEP-level access.   /* :226-230 */
```

`signer.c` is not an Apple signer: `signer_generate_test_keypair()` calls
`EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256")` (`:97`) to make a fresh local key. `record.c` signs
`AccountTokenSignature` only when `$TR4MPASS_SIGNING_KEY` is set; otherwise the field is empty
(`:50-82`). A signature from a key Apple has never seen is not a credential.

### 5.5 The only honest path already failed

`main.c:336-373` has `--activate-only`, a plain Albert client:
`session_get_info` → `session_drm_handshake_online` → `session_create_activation_info` →
`session_device_activation_online` → `session_activate`. That is the standard activation flow,
not a bypass. Measured on this phone on 2026-12-07 with `lab/tools/albert_probe.py`: stage 1 OK
(46 KB session blob), stage 2 HTTP 200 with a real `FDRBlob`/`SUInfo`/`serverKP`, stage 3 OK with
`FairPlayCertChain` and `ActivationRandomness`, stage 4 HTTP 200 but `application/x-buddyml` — a
43 KB Setup Assistant document, not an activation record. Apple signs the handshake and withholds
the record. The earlier locally built record failed one step later, at `Invalid IMEI/MEID.`
`--probe-albert` (`main.c:328-329`) stops after `drmHandshake` and never posts to
`deviceActivation`; it duplicates `lab/tools/albert_probe.py`.

These findings are consistent with the independent `ios-activation-protocol-notes` review
(`docs/negative-results.md:47-102`), which examined the identity-write design only. Its
conclusion stands — Path B appends a string to an iBoot variable and calls it session metadata
injection — and the step-2 abort means the append never happens.

## 6. The activation/record layer

`src/activation/` is the most reusable part:

- `activation.c` — talks to the `com.apple.mobileactivationd` lockdown service:
  `activation_get_state`, `activation_get_session_info`, `activation_get_info`,
  `activation_submit_record`, `activation_submit_record_with_session`,
  `activation_deactivate`, `activation_is_activated`.
- `session.c` — the offline handshake and `session_get_info` / `session_create_activation_info`
  / `session_activate`.
- `session_online.c` — the Albert HTTP flow:
  `drmHandshake` then `deviceActivation`, with the `MobileActivation-592.103.2` user agent.
- `record.c` — builds the activation record, pulls certs live via lockdownd when a client is
  available (`cert_extract.c`), and falls back to placeholders.
- `signer.c` — RSA/SHA-256 signing of the account token.

This mirrors the protocol in the ios-notes repo. It is a correct client for the *request* side;
it cannot manufacture the *response* (the ticket).

## 7. What `26.3-vulnerability.md` found

The project's own live testing on an iPad8,10 (A12Z) / iOS 26.3:

- Apple removed the factory activation commands in 26.2+: `CreateTunnel1FactoryActivationInfoRequest`,
  `CreateFactoryActivationInfoRequest`, `FactoryActivateRequest`, `DeactivateRequest`, etc.
  This is what broke the paid "checkm8.info"/iRemove-style services.
- Only six commands remain; every activation attempt returns `Invalid activation nonce` until
  the DRM session is established, and the DRM session refuses on a locked device.
- Lockdown flags (`allow-hactivation`, `FactoryDevice`, `InternalBuild`, …) persist but do not
  change the activation state; `mobileactivationd` reads SEP state, not those keys.
- AFC writes of `downloads.28.sqlitedb` / `BLDatabaseManager.sqlite` are accepted but not
  processed on 26.3 — the same finding that kills ApplePie.
- Captive-portal/WebSheet JavaScript execution is real and repeatable, but sandboxed.

This document is more valuable than the README's support table. It is a record of what was
measured, including the failures.

## 8. Build and tests

- `make` with `pkg-config` for libimobiledevice, libirecovery, libusb, libplist, OpenSSL,
  libcurl, libssh2. `start.sh` installs dependencies on Linux/WSL/macOS.
- `tests/` includes mock implementations for libusb, libirecovery, libssh2, libcurl,
  lockdownd, AFC and mobileactivation, plus `test_path_a_e2e.c` and `test_path_b_e2e.c`.
  This is the best test scaffolding in the collection — it lets the pipeline run without
  hardware.
- The mocks prove the code paths execute; they do not prove the exploit works on silicon.
- Path A is Linux-oriented (`lsusb`, `usbipd` WSL workaround). Native Windows is not the target.

## 9. Code quality and security observations

- **Honest comments in the critical files** (`path_b_identity.c`, `record.c`) contradict the
  README's support table. Trust the comments.
- **Path B's "success" criterion is weak.** `step_verify` checks `activation_is_activated()`,
  which on a device that was never activated will return false; there is no proof the identity
  step did anything.
- **`setenv` + reboot is not a persistence mechanism.** Nothing in the activation stack reads
  the modified variable.
- **SEP-bound fields are placeholders.** The record can look structurally valid and still be
  rejected at layer 6.
- **No signed payload verification** for the ramdisk/shellcode blobs; they are compiled-in.
- **Supply chain:** `start.sh` installs system packages and builds from source; review before
  running as root.

## 10. What is worth reusing

- The module registry (`bypass_module_t` with probe/execute) is a clean way to support multiple
  device families.
- The `activation/` layer is a compact C client for `mobileactivationd`, useful for protocol
  experiments.
- The mock harness is a good model for testing USB/daemon code without a device.
- `26.3-vulnerability.md` is the best public field notes on what Apple removed and when.

## 11. Verdict for your iPhone 12

Path A rejects A14 before it starts (chip DB). Path B cannot leave step 2: `path_b.c:110` sets
`dev->usb = NULL` and `path_b_identity.c:336` refuses exactly that state, on every run. If the
guard were removed, the write would set an iBoot variable that activation never reads, and the
flow would then submit a record with an empty `FairPlayKeyData`, an empty `RKCData`, and an empty
`SepNonce` to an unpatched daemon.

There is no version of this code that activates an A14 on 27.2.1. The missing piece is not a
function in the repository; it is Apple's signature, an SEP compromise, or a patched daemon, and
none of the three is reachable here. Full analysis:
[10-layer6-teardown.md](10-layer6-teardown.md).
