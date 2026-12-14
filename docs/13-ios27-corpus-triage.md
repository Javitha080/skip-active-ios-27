# 13 - iOS 27 corpus triage: there is no pre-activation app runtime

Measured 2026-12-14 against the lab device: iPhone13,2 (A14), iOS 27.2.1
(24B156), `ActivationState = Unactivated`, `BrickState = true`, USB.

This note answers one question: **can any public iOS 27 sandbox escape,
kernel PoC, or CVE reproducer execute before activation?** The answer is no
for every artifact in the current corpus, and the reason is structural, not a
missing trick. It also records what *does* run in this state, because that is
the only attack surface left.

## 13.1 What actually runs while Unactivated

The pre-activation UI is **Setup Assistant** (`Setup.app`, scene
`com.apple.purplebuddy-default`), not SpringBoard. The capture in
`docs/12` App. G shows Setup running as pid 6216 with the home path
suppressed:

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
| `Setup` (purplebuddy) | the only foreground app | scene log, pid 6216 |
| `PreboardService` | `preboardservice_v2`; one process per request | syslog pid 1071, 1073, ... |
| `lockdownd` | USB hello allow-list | pid 91 |
| `mobileactivationd` | activation record / session | pid 148 |
| `afcd` | media AFC | service `com.apple.afc` |
| diagnostics relay | read-only device diagnostics | service OK |
| `pcapd`, `syslog_relay`, `os_trace_relay` | capture | services OK |
| crash reporters | crash log copy | services OK |

There is no SpringBoard home screen, no `installd` client surface, and no
third-party app container in this state. `Setup.app` is Apple-signed, lives on
the sealed system volume, and is launched by launchd; it is not replaceable
from the host.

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

## 13.5 The only real target: Setup.app and the 13 daemons

If the goal is to leave the Activation Lock UI, the layer to attack is not an
app sandbox. It is one of:

1. **`mobileactivationd`** - the record/session parser and the state machine
   that decides `Unactivated`. Extensively probed; record/session forgery,
   options, and `SetValue` paths are closed. A parser bug here is the highest
   value because the daemon runs pre-activation and consumes host data.
2. **`Setup.app`** - the only app. Its inputs are the activation record
   (display only), `purplebuddy` preferences, localization assets, and the
   diagnostics/retail mode entry. A bug that changes its dismissal predicate
   for the FMIP pane would skip the UI, but not the Apple-signed ticket.
3. **`PreboardService`** - one recognized command, `CreateStashbag`, which
   always returns `{Skip: True, Version: 2}` and creates no stashbag. The
   command is a state query, not a write.
4. **`diagnostics_relay`** - read-only in every tested request. The open
   question is whether a mode-entry request starts `Diagnostics.app`, which
   would be a second app runtime. That is the next non-destructive experiment.

## 13.6 Next experiments

- Probe `diagnostics_relay` mode entry (`Enter` / `Exit`) with a reboot
  recovery plan; watch syslog for a new app process and for
  `InDiagnosticsMode = true`.
- Static: dump `Setup.app` classes around `FMIPLockChallenge` and the
  activation-record display path; identify any predicate that can be changed
  by a preference or a host-supplied value.
- Static: enumerate launchd plists whose services are in the hello allow-list
  and whose `ProgramArguments` spawn a helper; check for on-demand paths that
  are not in the 13-name list.
- If diagnostics mode starts an app, re-run this gate against that app's
  entitlements and services before touching any sandbox-escape PoC.

No new primitive, crash, or parser bug was found in this pass. The layer
scoreboard is unchanged: L1 open, L2 bypassable, L3 solved, L4 Apple-rooted,
L5 solved, L6 blocked.
