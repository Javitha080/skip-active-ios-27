# 13 - iOS 27 corpus triage: there is no pre-activation app runtime

Measured 2026-12-14 against the lab device: iPhone13,2 (A14), iOS 27.2.1
(24B156), `ActivationState = Unactivated`, `BrickState = true`, USB.

This note answers one question: **can any public iOS 27 sandbox escape,
kernel PoC, or CVE reproducer execute before activation?** The answer is no
for every artifact in the current corpus, and the reason is structural, not a
missing trick. It also records what *does* run in this state, because that is
the only attack surface left.

## 13.1 What actually runs while Unactivated

The foreground UI is **Setup Assistant** (`Setup.app`, scene
`com.apple.purplebuddy-default`). SpringBoard is also running: it owns the
cover-sheet stack and the scene manager, but the home path is suppressed. The
capture in `docs/12` App. G shows Setup running as pid 6216:

```
Updated sceneID:com.apple.purplebuddy-default: foreground = YES, underLock = NO
suppressedBundles: purplebuddy
HomeScreen: BG
```

The Find My pane is a cover sheet **above** Setup (`FMIPLockChallenge`), not a
fifth Setup screen. Dismissing it returns to Setup. The home screen is never
reachable while the activation record is unresolved.

Processes observed in the same state:

| Process | Role | Evidence |
|---|---|---|
| `Setup` (purplebuddy) | foreground app | scene log, pid 6216 |
| `SpringBoard` | scene manager and CoverSheet owner | `Resolved Stack (update(CoverSheet))`, `HomeScreen: BG` |
| `PreboardService` | `preboardservice_v2`; one process per request | syslog pid 1071, 1073, ... |
| `lockdownd` | USB hello allow-list | pid 91 |
| `mobileactivationd` | activation record / session | pid 148 |
| `afcd` | media AFC | service `com.apple.afc` |
| diagnostics relay | read-only device diagnostics | service OK |
| `pcapd`, `syslog_relay`, `os_trace_relay` | capture | services OK |
| crash reporters | crash log copy | services OK |

There is no reachable SpringBoard home screen, no `installd` client surface,
and no third-party app container in this state. `Setup.app` is Apple-signed,
lives on the sealed system volume, and is launched by launchd; it is not
replaceable from the host.

## 13.2 Live service surface, re-measured

`tools/skip27.py services --all` on 24B156 returns **13 offered** services:

```
com.apple.mobileactivationd          com.apple.afc
com.apple.mobile.heartbeat           com.apple.mobile.diagnostics_relay
com.apple.pcapd                      com.apple.syslog_relay
com.apple.mobile.notification_proxy  com.apple.mobile.insecure_notification_proxy
com.apple.os_trace_relay             com.apple.mobile.mobile_image_mounter
com.apple.preboardservice_v2
com.apple.crashreportmover           com.apple.crashreportcopymobile
```

The crash-report pair is offered **without** the `mobile.` prefix. The
`com.apple.mobile.crashreport*` spellings are `InvalidService`; testing only
those two names produces an 11-service count and is a naming artifact, not a
policy difference.

Every service that would imply an app runtime is refused:

| Candidate | Needed by | Verdict on 24B156 |
|---|---|---|
| `com.apple.mobile.installation_proxy` | installing any IPA/PoC app | `InvalidService` |
| `com.apple.springboardservices` | app/icon state | `InvalidService` |
| `com.apple.mobile.house_arrest` | app document access | `InvalidService` |
| `com.apple.streaming_zip_conduit` | airlift ZIP upload | `InvalidService` |
| `com.apple.atc` | airlift Books/AirTraffic sync | `InvalidService` |
| `com.apple.airtraffic` | AirTraffic host path | `InvalidService` |
| `com.apple.coremedia.mediaplaybackd.bytestream.xpc` | CVE-2026-112706 | `InvalidService` |
| `com.apple.mobile.file_relay` | file collection | `InvalidService` |
| `com.apple.mobilesync`, `com.apple.mobile.sync_data_class` | media sync | `InvalidService` |
| `com.apple.mobilebackup2` | backup/restore | `InvalidService` |
| `com.apple.mobile.software_update` | update path | `InvalidService` |

All twelve were probed on the live hello session with a start/close and no
frame sent; each raised `InvalidServiceError`.

## 13.3 Corpus gate

| Artifact | Claimed primitive | Runtime requirement | Gate |
|---|---|---|---|
| natsuk1 `F1OOB-PoC` | IOSurface F1 32-bit wrap -> same-context GPU OOB | installed app + `IOSurfaceRoot` user client | no app runtime |
| natsuk1 `XMLFuzz`, `FastPoC` | AGX sel8 / reconnect hang at cycle 18 | installed app + `AGXAcceleratorG14P` | no app runtime |
| natsuk1 `Natsuk1All` | combined harness | installed app | no app runtime |
| airlift | AirTraffic symlink escape -> write outside Media | paired Mac + `streaming_zip_conduit` + `atc` | services refused |
| `bad_query` / `worse_query` / `evenworse_query` | container-manager sandbox extension via App Group symlink | installed app with App Group entitlement | no install / no App Group |
| KAMUI (`kamui-escape`, BQTool) | MobileGestalt / PosterBoard escape | installed app + entitlements | no install |
| `filza-wq`, `WQToolkit` | repackaged Filza / container browser | re-signed IPA + App Group | no install |
| iOS27-Research-Exploits (JSBench) | CVE PoCs driven by an on-device JS console | installed JSBench app + network exec | no install |
| m2scaler | `AppleM2ScalerCSCDriver` row-stride kernel OOB | app + IOSurface transform | no app runtime; 27.3 beta |
| AVETemporal (CVE-2026-112705) | AppleAVE2 kernel OOB via VideoToolbox | app + VideoToolbox encode | fixed in 27.2; no app |
| CVE-2026-112706 | CoreMedia live-fd leak to any app | app + mediaplaybackd XPC | fixed in 27.2; service refused |
| CVE-2026-112611 | CoreGraphics PDF overflow | app rendering a PDF | app runtime |
| CVE-2026-111497 / broccoli2shell | Brotli decoder OOB write | server-side HTTP decoder | not a device surface |
| version-safe-erase | SetupKit EACS in Nearby Recovery | NeRD environment | erase only, not Lock bypass; destructive |
| iOS-kernel-UAF | methodology, no code | none | no primitive |
| WQGuard | detector / static analyzer | app | no primitive |

## 13.4 Why each class fails here

**Sandbox escapes need a sandbox.** The query family (`bad_query`,
`worse_query`, `filza-wq`, `WQToolkit`) resolves the caller's own App Group
container and consumes a `sandbox_extension` token. Both the app and its App
Group signature must exist. Pre-activation there is no third-party app, no
`installd` client, and `installation_proxy` is refused. The Primitive is
downstream of a step that cannot happen.

**Kernel PoCs need a user client.** F1, AGX, m2scaler and AVE2 all open an
IOKit user client from an app process. `Setup.app` does not call those
selectors with attacker data, and the host has no way to make it. Even a
perfect kernel bug would be unreachable without code execution first.

**airlift is the closest miss, and still closed.** It does not install an app;
it abuses the Books sync path. But the live surface refuses both services it
needs (`com.apple.streaming_zip_conduit` and `com.apple.atc`), and its own
README requires a paired Mac that the phone trusts. Pairing exists; the sync
daemons do not start in the hello state. This is the one artifact worth
re-testing if a future build exposes `atc` before activation.

**The patched CVEs are patched twice over.** CVE-2026-112706 and
CVE-2026-112705 were fixed in 27.2; the device runs 27.2.1. The fd-leak PoC
also needs an app to connect to the XPC service, which does not exist here.

## 13.5 The only real target: Setup.app, SpringBoard, and the 13 daemons

If the goal is to leave the Activation Lock UI, the layer to attack is not an
app sandbox. It is one of:

1. **`mobileactivationd`** - the record/session parser and the state machine
   that decides `Unactivated`. Extensively probed; record/session forgery,
   options, and `SetValue` paths are closed. A parser bug here is the highest
   value because the daemon runs pre-activation and consumes host data.
2. **`SpringBoard` / `Setup.app`** - the running UI stack. The FMIP pane is a
   CoverSheet owned by SpringBoard, displayed above the suppressed
   `purplebuddy` scene. Inputs are the activation record (display only),
   `purplebuddy`/SpringBoard preferences, localization assets, and the
   diagnostics/retail mode entry. A bug that changes the pane's dismissal
   predicate would skip the UI, but not the Apple-signed ticket.
3. **`PreboardService`** - one recognized command, `CreateStashbag`, which
   always returns `{Skip: True, Version: 2}` and creates no stashbag. The
   command is a state query, not a write.
4. **`diagnostics_relay`** - read-only in every tested request. All twelve
   mode/app-launch names were sent on 2026-12-14 and every one returned
   `UnknownRequest`; there is no second app runtime to reach from here
   (§13.7).

## 13.6 Setup.app's local inputs, 24B156 (static + live)

The only foreground app is `Setup.app`. Its pre-activation inputs were mapped
in the 24B156 binary (`analysis/rootfs_extract/Applications/Setup.app/Setup`,
base `0x100000000`) and then read live through the trusted lockdown session.

**The Find My pane is an activation-server page, not a local gate.**
`-[ActivationController remoteUIController:willPresentObjectModel:modally:]`
(`0x100083ba0`) compares the object-model page name against
`CFSTR("FMIPLockChallenge")` (`0x100083c84`) and hands the page to the local
`FMIPLockChallenge` controller. `-[ActivationController
_activateWithPasscode:fromObjectModel:]` (`0x100082924`) does the same for
`CFSTR("FMIPLockPasscode")` (`0x10008384c`). Both names arrive in the
activation RemoteUI object model; the credential check behind them is Apple's.
Dismissing the pane is not a local boolean.

**The demo/early-exit flags come from the signed record, not a switch.**
`-[BuddyActivationRecord initWithActivationRecordDictionary:]` (`0x10004dbdc`)
reads `DeviceConfigurationFlags` from the record dictionary and stores it at
`self+8`. `-impliesDemod` (`0x10004dd78`) is `(flags & 6) != 0`;
`-impliesEarlyExit` (`0x10004de38`) is false when bits 4 and 1 are both set,
otherwise it returns `impliesDemod`. The dictionary is the server's activation
record; the host cannot author its flags without the record signature.

**The debug restore-state file needs a preference that is absent.**
`+[BuddyRestoreState _debugRestoreStateFileURL]` (`0x100030900`) asks
`buddyPreferencesInternal` for `CFSTR("DebugRestoreStateFile")` and builds an
`NSURL` with `fileURLWithPath:`. `+[BuddyRestoreState
_loadDebugRestoreStateFileIfNeededIntoPreferences:]` (`0x100030bdc`) runs only
when all of these hold: the preferences object is the shared
`buddyPreferences`; `_BYSetupAssistantHasCompletedInitialRun()` is false;
`showiCloudRestoreOnLaunch` is absent; the URL is non-nil; the file exists.
It then loads the dictionary, calls `_loadModernState:`, sets `productBuild`
from `currentConfiguration`, and persists the state. There is no default path:
without the preference the method returns before touching the filesystem.

Live read of the trusted session
(`lab/snapshots/trust-20261214-153038.json`):

```
com.apple.purplebuddy:
  SetupDone = False
  SetupState = WaitForActivation
  Language = en          Locale = en_US
  GuessedCountry = [SG]  setupMigratorVersion = 13
  DebugRestoreStateFile      -> MissingValue
  showiCloudRestoreOnLaunch  -> MissingValue
com.apple.purplebuddy.internal     -> every tested key MissingValue
com.apple.purplebuddy.notbackedup  -> every tested key MissingValue
```

The stage is `WaitForActivation`; the debug file key does not exist, and the
domain is `SetProhibited` from the host (App. F), so this input cannot be
armed pre-activation. The same wall applies to `BuddyPendingRestoreState`:
the host path into it is `mobilebackup2`/`house_arrest`, both refused.

## 13.7 `diagnostics_relay` refuses every mode or app-launch request

Twelve names were sent on 2026-12-14 on the live hello session, with the
read-only `MobileGestalt` request before and after
(`lab/tools/diag_mode_probe.py`,
`lab/snapshots/diag-mode-20261214-110559.json`):

```
GetUserInterfaceStatus        UnknownRequest
GetMode                       UnknownRequest
DiagnosticsMode               UnknownRequest
EnterDiagnosticsMode          UnknownRequest
ExitDiagnosticsMode           UnknownRequest
Enter                         UnknownRequest
Exit                          UnknownRequest
Run                           UnknownRequest
ProcessList                   UnknownRequest
GetProcessList                UnknownRequest
LaunchApplication:<bundle>    UnknownRequest
OpenApplication:<bundle>      UnknownRequest
```

`MobileGestalt` returned `Success` before and after, and no
`InDiagnosticsMode` key was produced. No mode entry among the twelve plausible
names is accepted from the host; the relay does not start `Diagnostics.app` or
a second app runtime in this state. This closes the last service-side
candidate for obtaining an app sandbox before activation.

## 13.8 Trust pairing does not widen the hello surface

The operator accepted the on-device "Trust This Computer" prompt on
2026-12-14. The host is now paired (`LockdownClient.paired == True`), and the
surface was re-measured (`lab/snapshots/trust-20261214-153038.json`):

| Measurement | Before trust | After trust |
|---|---|---|
| Offered lockdown services | 13 / 25 | 13 / 25 (identical names) |
| `installation_proxy`, `house_arrest`, `streaming_zip_conduit`, `atc` | `InvalidService` | `InvalidService` |
| AFC root | `/var/mobile/Media` | `/var/mobile/Media` |
| AFC `/var`, `/var/mobile/Library/Preferences` | not resolvable | not resolvable (`status 8`) |
| Activation state | `Unactivated`, `BrickState=true` | `Unactivated`, `BrickState=true` |

Trust changes host authentication, not the activation-state allow-list. The
hello service list is keyed to `ActivationState`, and the Setup domain remains
`SetProhibited`; pairing alone yields no new write channel.

The daemon-level probes are unchanged as well. `ma_command_probe.py` on
2026-12-14 returned the same 7 recognized commands and the same replies as the
2026-12-07 snapshot (`lab/snapshots/ma-command-20261214-153656.json`); the only
textual differences in `CreateTunnel1ActivationInfoRequest` and
`CreateActivationInfoRequest` are the `NSUnderlyingError` object pointers
(`0x7db12045a0` -> `0x7db30151a0`). `ma_options_probe.py` returned the same
innermost error for all ten Options cases as
`ma-options-20261208-020957.json`, including
`Activation record is missing the account token XML.` for the token-dict case
(`lab/snapshots/ma-options-20261214-153824.json`). Trust does not move the
`mobileactivationd` verifier.

## 13.9 Next experiments

- The local input surface is now closed: FMIP page (server), demo flags
  (server record), debug restore file (absent preference), diagnostics mode
  (no such command), trust (allow-list unchanged). Do not re-run these.
- Remaining target is a memory-safety bug in one of the 13 reachable daemons'
  host-facing parsers. `mobileactivationd` has been the most probed. The least
  covered host input is `afcd` path canonicalization on 24B156 (read/stat
  opcodes only under this lab's rules); `lockdownd`'s command set is already
  mapped and its writes are refused.
- Any new primitive must be demonstrated from one of the 13 service
  protocols; an app-sandbox escape still requires an app runtime that this
  state does not have.

## 13.10 `Options[FactoryActivation]` is a real host lever on the create-info path

The dispatcher `init_lockdown_server_block_invoke` (`0x1002e55c0`) reads a
top-level `Options` dictionary at `0x1002e5944`, but consumes only one key:
`Options[FactoryActivation]` (`0x1002e598c`, `boolValue` at `0x1002e59e4`).
The bool is used at `0x1002e5b18` in the `CreateActivationInfoRequest` /
`CreateTunnel1ActivationInfoRequest` branches: true calls
`createActivationInfoWithCompletionBlock:` (`0x1002e5b94`), false takes the
`Value`-as-NSData / `MissingActivationRecord` path. It has no effect on
`HandleActivationInfoRequest`.

Live on 24B156 (`lab/tools/ma_factory_opt_probe.py`,
`lab/snapshots/ma-factory-opt-20261214-164450.json`): both create-info
commands return `Failed to retrieve activation info. ... Failed to establish
session. / Invalid input.` with no Options, and a `Value` with
`Options={FactoryActivation:1}`. State stays `Unactivated` /
`BrickState=true`.

The returned Value is a complete factory activation-info response (local
evidence; it contains device identifiers): `ActivationInfoComplete=true`,
`ActivationInfoXML` 2969 B, `FairPlayCertChain` 2812 B (three DER
certificates), `FairPlaySignature` 128 B. No tunnel, DRM handshake, network,
or pairing is involved.

## 13.11 The blob is device-signed and still stops at the same gate

The FairPlay signature verifies as RSA-1024 PKCS#1 v1.5 / SHA-1 over the
exact XML bytes with the leaf certificate; the chain is the device FairPlay
leaf -> Apple FairPlay CA -> Apple Root CA (2048). It is a real device
attestation, not an Apple activation ticket.

Submitting the blob as the record (`AccountToken` = `AccountTokenXML` = the
XML bytes, `AccountTokenSignature` = `FairPlaySignature`,
`FairPlayCertChain`, leaf PEM and DER variants;
`lab/tools/ma_fairplay_record_probe.py`) reaches `Failed to activate
device.` with the inner chain `Failed to validate activation record with
factory certificates.` -> `Failed to verify activation record certificate.`
-> `Failed to verify account token signature.` on the first (fresh-nonce)
submission; later submissions get `Invalid activation nonce.` The nonce in
the factory XML is accepted once, but the verifier does not use the supplied
FairPlay leaf as the token key (the same signature verifies offline against
that leaf, so the key is not the leaf). No state change.

This also explains the dead host Options matrix. The dispatcher handler
`-[MobileActivationDaemon handleActivationInfo:withCompletionBlock:]`
(`0x10032cdc4`) allocates a fresh NSMutableDictionary at `0x10032d008`, sets
`UseFactoryCertificates` to `kCFBooleanTrue` (bind at `0x1003fb198`) at
`0x10032d018`, adds `ActivationRandomness` from the session nonce, and calls
`_handle_activate(record, options, &err)` at `0x10032d0f4`. `_handle_activate`
(entry `0x1002fce30`, not `0x1002fce48`) saves x2 and merges it with
`addEntriesFromDictionary:` (`0x10034f780`). Host `Options` never enters that
dictionary. The WithSession handler (`0x10032f218`) injects only
`UseCommittedUIK` and sits behind the ARS/session check.

The factory-info path is a new reachability primitive, not a skip. The layer
scoreboard is unchanged: L1 open, L2 bypassable, L3 solved, L4 Apple-rooted,
L5 solved, L6 blocked. No crash or parser bug was found in this pass.

## 13.12 The "dispatch table at `0x100437dd0`" is LC_SYMTAB

gate29/gate30 read qwords at `0x100420380`, `0x100420390`, `0x1004203b0`
and `0x100437dd0` and treated them as a data table because each contains
`0x1002fce30`. All four addresses are in `__LINKEDIT` and belong to no
section. The qword is the `n_value` field of an `nlist_64` entry.

The real entry is `[10032]` at file offset `0x437dc8`: `strx=0x4961`,
`type=0xf`, `sect=1`, `value=0x1002fce30`, name `_handle_activate`. Its
neighbours in symbol-table order are `_handle_deactivate` (`0x1002fc178`),
`_handle_recert` (`0x1002fef74`) and `_handle_unbrick` (`0x1002fef1c`), not
dispatcher peers. The `0x100420380/390/3b0` reads are the same `n_value`
field in local/alias `nlist` entries (`type=0x24`/`0x4e`), and the adjacent
`0x0000010f000049xx` qwords are the next entry's `strx/type/sect/desc`.

There is no function-pointer dispatch table in `__DATA`. The only
dispatcher slot is `0x1003d1560` (`__DATA_CONST`, chained rebase) ->
`HandleActivationInfoRequest`, decoded in §13.6. Evidence:
`lab/tools/gate35.py`, `lab/disasm/gate35.txt`.

## 13.13 The dispatcher command set is exactly seven

Every `cfstring` referenced by the dispatcher (`0x1002e55c0`..`0x1002e6540`)
resolves to these command names and keys:

```
CreateActivationInfoRequest              CreateTunnel1ActivationInfoRequest
HandleActivationInfoRequest              HandleActivationInfoWithSessionRequest
CreateTunnel1SessionInfoRequest          GetActivationStateRequest
DeactivateRequest
Command  Options  FactoryActivation  Value  ActivationRecord
ActivationResponseHeaders  ARS  HostProcessName
```

That is seven commands. The 28-name live sweep
(`lab/snapshots/ma-command-20261214-153656.json`) recognized exactly the same
seven; the other 21 returned `Received unknown command`. There is no hidden
command in the dispatcher. `HostProcessName` is only stored with `_data_ark_set`
(`0x1002e5710`) before the message loop; it is not a gate.

## 13.14 The record root is an embedded 2014 Apple certificate

`_iPhoneActivationPEM` (`0x100353f48`, length 1501 as a uint32 at
`0x100354528`) is one PEM certificate, no private key. It is
`CN=Apple iPhone Activation, OU=Apple iPhone, O=Apple Inc., C=US`, issued by
`CN=Apple iPhone Certification Authority`, serial 2, valid 2007-04-16 to
2014-04-16, RSA-1024 / SHA-1, not self-signed.

`_copyRootCertificate` (`0x10031125c`) parses that PEM, and
`_verify_activation_record_certificates` calls it at `0x1003243e4`,
`0x1003245a0` and `0x100324604` (also `_verify_ucrt`, `_storeDCRT`,
`_issueClientCertificateWithReferenceKey` and the Sydro migration). The
activation-record certificate is therefore checked against this Apple anchor;
the device FairPlay leaf chains to Apple Root CA instead, which is why the
factory blob stops at `Failed to verify activation record certificate.` before
the token-signature check. No private key for this anchor is in the binary.
Evidence: `lab/tools/gate37.py`, `lab/disasm/gate37.txt`.
