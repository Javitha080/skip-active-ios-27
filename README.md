# skip-active-ios-27

Pre-activation research on an Activation-Locked iPhone: what the device
actually exposes at the Hello screen, which public iOS 27 exploits can run
there, and the harness that measures it.

**Live status, 2026-12-14:** iPhone13,2 (A14), iOS 27.2.1 (`24B156`),
`ActivationState = Unactivated`, `BrickState = true`. The device stays on the
Apple Activation Lock screen. No bypass is claimed.

This repository is the working record of the investigation, not a promise of
one. It ships:

- the pre-activation **service auditor** (`tools/skip27.py`),
- a measured map of the six activation layers,
- the full corpus gate: every public iOS 27 PoC and sandbox escape collected
  for this project, and whether it can execute before activation,
- the negative results, because they are the useful part.

There are no device identifiers, no private logs, no signing material, and no
copies of third-party PoC source in this tree. Third-party work is cited by
repository and commit behavior, not vendored.

---

## The short version

An unactivated iPhone does not run a normal userspace. It runs
**SpringBoard** with the home path suppressed, **Setup Assistant**
(`Setup.app`, `com.apple.purplebuddy`) in the foreground, `lockdownd`,
`mobileactivationd`, `PreboardService`, `afcd`, the diagnostics relay, and
the capture services. There is no third-party app, no app container, and no
install surface.

That single fact invalidates the entire class of app-sandbox escapes for this
state:

| Layer | What it is | State |
|---|---|---|
| L1 | USB hello service allow-list | **open**, 13 services, no code execution |
| L2 | activation record / session protocol | **bypassable**, record still unresolved |
| L3 | Setup Assistant state machine | **solved** - the FMIP pane is a cover sheet |
| L4 | userland trust / MobileGestalt | **Apple-rooted** |
| L5 | six-write activation chain | **solved** on paper |
| L6 | Apple-signed activation ticket bound to the device | **blocked** |

The Activation Lock screen is not an app you can replace. The Locked-to-Owner
pane is SpringBoard's cover sheet, and the Find My challenge inside Setup is a
page in the activation RemoteUI flow whose page name and credential check come
from the activation server. Neither has a local dismiss flag that flips from a
host-writable input. The record needs an Apple-signed L6 ticket. The public
corpus does not contain one, and none of the public PoCs can run early enough
to matter.

Measured service surface on `24B156` (`tools/skip27.py services --all`):

```
com.apple.mobileactivationd          com.apple.afc
com.apple.mobile.heartbeat           com.apple.mobile.diagnostics_relay
com.apple.pcapd                      com.apple.syslog_relay
com.apple.mobile.notification_proxy  com.apple.mobile.insecure_notification_proxy
com.apple.os_trace_relay             com.apple.mobile.mobile_image_mounter
com.apple.preboardservice_v2
com.apple.crashreportmover           com.apple.crashreportcopymobile
```

Everything that would imply an app runtime is refused with
`InvalidServiceError`: `installation_proxy`, `springboardservices`,
`house_arrest`, `streaming_zip_conduit`, `atc`, `airtraffic`,
`coremedia.mediaplaybackd.bytestream.xpc`, `file_relay`, `mobilesync`,
`sync_data_class`, `mobilebackup2`, `software_update`.

## Corpus gate

| Artifact | Primitive | Can it run pre-activation? |
|---|---|---|
| natsuk1 F1OOB / XMLFuzz / FastPoC | IOSurface F1 wrap, AGX sel8, reconnect hang | **No** - needs an installed app + IOKit user client |
| airlift | AirTraffic symlink escape | **No** - `streaming_zip_conduit` and `atc` refused |
| bad_query / worse_query / evenworse_query | container-manager sandbox extension | **No** - needs an installed app with an App Group |
| KAMUI | MobileGestalt / PosterBoard escape | **No** - needs an installed app and entitlements |
| filza-wq / WQToolkit | repackaged container browsers | **No** - needs a re-signed IPA + App Group |
| iOS27-Research-Exploits | JSBench-driven CVE PoCs | **No** - needs JSBench installed |
| m2scaler | AppleM2ScalerCSCDriver kernel OOB | **No** - app + IOSurface; 27.3 beta |
| AVETemporal (CVE-2026-112705) | AppleAVE2 kernel OOB | **No** - app + VideoToolbox; fixed in 27.2 |
| CVE-2026-112706 | CoreMedia live-fd leak | **No** - fixed in 27.2 and the XPC service is refused |
| CVE-2026-112611 | CoreGraphics PDF overflow | **No** - needs an app rendering a PDF |
| CVE-2026-111497 / broccoli2shell | Brotli decoder OOB write | **No** - server-side HTTP, not a device surface |
| version-safe-erase | SetupKit EACS erase | **Wrong goal** - erases the device, does not clear Lock |
| iOS-kernel-UAF / WQGuard | methodology / detector | no runnable primitive |

Full analysis with evidence citations: [`docs/13-ios27-corpus-triage.md`](docs/13-ios27-corpus-triage.md).

The closest miss is **airlift**: it does not install an app, it abuses the
Books sync path. But the hello session refuses both services it needs, and it
requires a paired Mac that the phone trusts. It is the one artifact worth
re-testing if a future build exposes `atc` before activation.

## Update - 2026-12-14: Trust accepted, surface unchanged

The device accepted a "Trust This Computer" pairing during this session. The
host is now paired (`paired=True`), and nothing else changed:

| Measurement | Result |
|---|---|
| Offered services | 13 / 25, same names as the unpaired session |
| `installation_proxy`, `house_arrest`, `streaming_zip_conduit`, `atc` | `InvalidService` |
| AFC root | `/var/mobile/Media`; `/var/mobile/Library/Preferences` not reachable |
| Setup domain | `SetupDone=false`, `SetupState=WaitForActivation` |
| Activation state | `Unactivated`, `BrickState=true` |
| `DebugRestoreStateFile` in Setup domains | `MissingValue` in all three |

Trust changes host authentication, not the activation-state allow-list. The
other two negatives from this pass:

- `diagnostics_relay` returned `UnknownRequest` for all twelve mode/app-launch
  names (`GetMode`, `Enter`, `LaunchApplication:`, ...). It cannot start a
  second app runtime.
- `Setup.app`'s debug restore-state loader
  (`+[BuddyRestoreState _debugRestoreStateFileURL]` / `_loadDebugRestoreStateFileIfNeededIntoPreferences:`)
  needs the `DebugRestoreStateFile` preference, which is absent and
  `SetProhibited` from the host. There is no default path.

Details and exact addresses: [`docs/13-ios27-corpus-triage.md`](docs/13-ios27-corpus-triage.md)
§13.6-13.8 and [`RESEARCH.md`](RESEARCH.md) (2026-12-14 addendum).

## Update - 2026-12-14: `Options[FactoryActivation]` opens a create-info path

The dispatcher's top-level `Options` dictionary is read at one site and consumed for one
key. `Options[FactoryActivation] = true` switches `CreateActivationInfoRequest` and
`CreateTunnel1ActivationInfoRequest` from the session route (`Failed to establish
session.`) to `createActivationInfoWithCompletionBlock:`. The reply is a complete factory
activation-info `Value` with `ActivationInfoComplete = true`: the activation-info XML, a
three-certificate FairPlay chain and a 128-byte FairPlay signature, with no tunnel, DRM
handshake, network or pairing. `tools/factory_activation_probe.py` measures the branch.

The signature is a genuine device attestation (RSA-1024 PKCS#1 v1.5 / SHA-1 over the exact
XML, device FairPlay leaf -> Apple FairPlay CA -> Apple Root CA). Submitting the blob as an
activation record reaches the factory-certificate verifier and stops at `Failed to verify
account token signature.`; the verifier does not use the supplied FairPlay leaf as the
token key. State stays `Unactivated`, `BrickState=true`. The returned blob carries device
identifiers and is not shipped.

## The tool

`tools/skip27.py` is a read-only auditor for this state. It never writes, never
mounts an image, never touches NVRAM, and never calls restore.

```sh
python -m pip install -r tools/requirements.txt

python tools/skip27.py state
python tools/skip27.py services --all
python tools/skip27.py diag
python tools/skip27.py preboard
python tools/skip27.py syslog --seconds 30 --out hello.log
python tools/skip27.py snapshot --out reports/
```

Sample output from the lab device:

```
ProductType     = iPhone13,2
ProductVersion  = 27.2.1
BuildVersion    = 24B156
ActivationState = Unactivated
BrickState      = True

  OK                     com.apple.mobileactivationd
  ...
  OK                     com.apple.preboardservice_v2
  InvalidServiceError    com.apple.mobile.installation_proxy
  InvalidServiceError    com.apple.streaming_zip_conduit
```

`preboard` records the one recognized command:

```
no-manifest        {'Skip': True, 'Version': 2} (0.05s)
empty-manifest     {'Skip': True, 'Version': 2} (10.08s)
plist-empty-dict   {'Skip': True, 'Version': 2} (10.05s)
```

`CreateStashbag` is a state query. It returns the same shape for every
manifest tested (empty data, 64 zero bytes, ASCII junk, nested plist, integer
and string `ManifestVersion`) and creates no stashbag. The old command names
return `{'Error': True, 'Version': 2}`.

## Layout

```
tools/skip27.py            pre-activation service auditor (read-only)
tools/factory_activation_probe.py  Options[FactoryActivation] branch, reply shapes only
docs/13-...                live corpus gate, 2026-12-14
docs/00-12                 layer-by-layer research record
RESEARCH.md                the long-form operator report
```

Start with `docs/13` for the current state, then `docs/07` for the layer map
and `docs/12` for the full evidence ledger.

## What this is not

- It is not an unlock tool. There is no Activation Lock bypass here.
- It is not a jailbreak. No kernel primitive is claimed or shipped.
- It is not a collection of other people's exploits. Third-party PoCs stay
  upstream; this tree records whether they can run and why.
- It is not tested on a device it does not own. The one device used for every
  measurement is the operator's own.

## Responsible disclosure

The kernel findings referenced here are other researchers' work; report them
to Apple, not here. For this repository's own measurements, open an issue.
Do not run any PoC against a device you do not own.
