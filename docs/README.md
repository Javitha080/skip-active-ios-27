# The collection — reading guide

> **Current note (2026-12-14):** start with
> [13 - iOS 27 corpus triage](13-ios27-corpus-triage.md). It re-measures the
> hello surface and closes every public iOS 27 sandbox escape for the
> pre-activation state. The index below is the original seven-repository review.

Seven extracted repositories, all in the activation-lock / Apple-account space. They are not
variants of one tool: they attack different layers, and only one of them is honest about what
works on iOS 27.

Read this index first, then the docs in the order below. Every claim in the docs is tied to a
file and line in the private lab workspace; the file references are kept as provenance for the
measurements.

## The one-paragraph truth

The device-side bypass tools (ApplePie, R1nderPest, tr4mpass, iCloud-bypass-via-USB) all depend on
an entry point that no longer exists on an iPhone 12 / A14 / iOS 27.2.1: a BootROM exploit
(A5–A11 only), a Books/Downloads asset-parsing bug (dead by iOS 26.3), or an identity/session
trick that was never finished. The account-side tools (iActivator, appleservices) can activate a
device only with the owner's Apple ID; they do not remove Activation Lock. The research notes
(ios-activation-protocol-notes) are the only source measured on 27.2.1, and they stop at layer 6:
Apple's signed baseband ticket.

## Live result on your iPhone 12 (2026-12-07)

The phone is A14 / iOS 27.2.1 (`24B156`), `Unactivated`, Find My locked, baseband ticket V2.
Layers 1–5 reproduced exactly; one record with the extracted `ActivationRandomness` returned
`Invalid IMEI/MEID.` and the state stayed `Unactivated`. The four online Albert stages were then
measured directly: session-info OK, `drmHandshake` HTTP 200 with a real `FDRBlob`, activation-info
OK with the randomness — and `deviceActivation` HTTP 200 returning a 43 KB
`application/x-buddyml` Setup Assistant document instead of an activation record. Apple completes
the handshake and withholds the record; no client-side change affects that. AFC on this build
creates empty files but refuses content writes (`ConnectionTerminatedError`), directory creation
(`MAKE_DIR` → `PERM_DENIED`), and metadata changes; syslog names the gate
(`__AFCActivationStateAllowsOperationOnPath`, `0xE800400A`). The ApplePie/R1nderPest deployment
step therefore cannot land a payload. The 2026 iOS advisory wave was also verified: 11 CVEs
checked, all fixed on this build, including three CISA KEV entries. The two "active" repositories
were probed and torn down line by line: R1nderPest's payload service is alive but serves a static
iOS 26.1 / US-unit payload and returns HTTP 500 for 27.2.1, and tr4mpass Path B aborts at step 2
of 10 by construction. Neither attacks layer 6. Details:
[08-lab-and-next-steps.md](08-lab-and-next-steps.md),
[10-layer6-teardown.md](10-layer6-teardown.md),
[09-ios27-advisory-landscape.md](09-ios27-advisory-landscape.md), and
`lab/session-2026-12-07.md`.

One offline result closes the architecture question. vphone-cli's hacktivation patch rewrites
`-[DeviceType should_hactivate]` to `mov x0, #1; ret` in an offline rootfs, and a pulled tvOS 27.2
daemon shows why that is enough: a true getter makes `_dealwith_activation` write `Activated` into
DataArk and return before L6. The VM does not get an activation record; it gets a daemon told not
to ask. On this phone the Boolean is `false` in a signed binary, and the missing edge is the write
primitive, not the activation logic.

## The collection at a glance

| # | Doc | Project | Language | What it really is | Works on A14 / 27.2.1? |
|---|---|---|---|---|---|
| 07 | [07-ios-activation-notes.md](07-ios-activation-notes.md) | ios-activation-protocol-notes | Python docs + probes | Live six-layer map of `mobileactivationd` on 27.2.1 | It is the measurement, not a bypass. Layer 6 blocked |
| 01 | [01-applepie.md](01-applepie.md) | ApplePie | Python + Flask | Three-stage Books/Downloads asset payload, AFC + 3 reboots | No. Vector dead; support check lies |
| 02 | [02-r1nderpest.md](02-r1nderpest.md) | R1nderPest | Python + PyQt5 | ApplePie's predecessor; payloads from a third-party VPS (alive, no 27.2.1 profile) | No |
| 03 | [03-tr4mpass.md](03-tr4mpass.md) | tr4mpass | C99 | checkm8 for A5–A11; unfinished "Path B" for A12+ (aborts at step 2/10) | No. Path A can't target A14; Path B never reaches activation |
| 04 | [04-iactivator.md](04-iactivator.md) | iActivator | Python + pywebview | Apple-server activation + Setup automation; **not** a bypass | Only with owner credentials / unlocked device |
| 05 | [05-icloud-bypass-usb.md](05-icloud-bypass-usb.md) | iCloud-bypass-via-USB | Python | checkra1n + SSH, renames `Setup.app` | No. checkra1n is A11 and below |
| 06 | [06-appleservices.md](06-appleservices.md) | appleservices | Go | Apple ID SRP/2FA/APS/iCloud account client | Not a device tool; account-side only |
| 08 | [08-lab-and-next-steps.md](08-lab-and-next-steps.md) | — | — | Live lab results on your iPhone 12: protocol probes, AFC surface, next steps | Measurement only; layer 6 and AFC write are the blockers |
| 09 | [09-ios27-advisory-landscape.md](09-ios27-advisory-landscape.md) | — | — | 2026 iOS advisories checked against this build: NVD, KEV, GHSA, Apple | All checked CVEs patched; none bypass layer 6 |
| 10 | [10-layer6-teardown.md](10-layer6-teardown.md) | R1nderPest + tr4mpass | — | Line-level teardown of both "active" repos: the paid-server payload, the step-2 abort, the offline handshake | Neither attacks layer 6. Not upgradeable |
| 11 | [11-six-write-chain.md](11-six-write-chain.md) | R1nderPest | — | The six-write chain verified field by field against the served artifacts, plus the write matrix on the live phone | Chain is real; all three host writes denied; endpoint is a capability cache, not activation |
| 12 | [12-ios27-chain-plan.md](12-ios27-chain-plan.md) | all + lab | — | Layer-by-layer architecture, repo-to-layer mapping, eight candidate chains, test matrix, and stop conditions | No public chain; L6 is the wall. Chain A (daemon RCE) is the only local target |

## Recommended reading order

1. **07 — ios-activation-notes.** The ground truth. Learn the six layers and the layer-6 wall
   before touching any bypass tool. Everything else is judged against this.
2. **01 — ApplePie.** The most complete device-side bypass attempt. Study the payload stages,
   the GUID discovery, and the deployment choreography — those are reusable techniques even
   though the vector is dead.
3. **02 — R1nderPest.** The original version of the same idea. Shows what ApplePie changed and
   why (local payload generation vs a remote PHP service).
4. **03 — tr4mpass.** The C attempt at both eras. Read Path A to see a real checkm8 pipeline;
   read Path B to see how a "supported device" table can be built on a stub.
5. **04 — iActivator.** The legitimate activation path. This is what "activation" means when the
   device is not Activation Locked.
6. **05 — iCloud-bypass.** Small and old, but the usbmux relay is a clean teaching example.
7. **06 — appleservices.** Different problem domain: account authentication and 2FA. Read only
   if you care about the Apple ID side.
8. **08 — lab.** What we ran on your phone, what it returned, and what can still be tested.
9. **09 — advisories.** The 2026 CVE wave checked against this build. Read after 08; it closes
   the "maybe a new exploit" question with sources instead of predictions.
10. **10 — layer-6 teardown.** Read this when someone says a repo is "active, so it can be
    upgraded". It traces both tools to the exact instruction where they stop and shows why the
    missing piece is an Apple signature, not a function.
11. **11 — six-write chain.** The deepest look at the R1nderPest mechanism: every field in the
    served SQLite and plist payloads, the three corrections to the circulated description, and
    the measured transport gate that stops all three host-side writes.
12. **12 — chain plan.** The synthesis: six-layer architecture, every repo mapped to the layer it
    attacks, eight candidate chains with their missing primitives, the AFC opcode matrix, the
    daemon parser corpus, and the stop conditions. Read this when deciding whether any new claim
    changes the verdict.

## Status labels used in every doc

- **LIVE** — code path is implemented and could plausibly run on its stated target.
- **DEAD** — depends on a bug/command/daemon behavior that no longer exists on the target.
- **SCAFFOLD** — code exists, compiles, but the key step is a TODO or a placeholder.
- **ACCOUNT** — legitimate account operation; requires credentials; not a lock bypass.
- **RESEARCH** — measurement/documentation, does not modify the device.

## The three questions to ask of any claim

1. **What is the entry point?** BootROM, a userland daemon parsing a file, a network service, or
   Apple's own activation server?
2. **What does it write?** A file, an NVRAM variable, an XPC message, a signed record? Does that
   thing survive a reboot and is it read by the component that enforces the lock?
3. **What does it still need from Apple?** A signature, a ticket, a nonce, an account token? If
   the answer is "a signature", local code cannot finish the job.

The docs apply these three questions to every project.
