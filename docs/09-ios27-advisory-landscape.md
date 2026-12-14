# 09 — iOS 27 advisory landscape and this phone

This document tests the December 2026 iOS vulnerability claims against primary sources, then
against the phone in this workspace. It is not a summary of news: every CVE below was resolved
through NVD, checked against CISA KEV, cross-referenced with GitHub's Advisory API, and compared
with Apple's own security-content pages and the signed firmware list.

The result is narrow and useful:

- The phone is on **iOS 27.2.1, build 24B156** — the newest signed firmware for `iPhone13,2`
  as of 2026-12-07.
- **All 11 CVEs checked are fixed on this build**, including the three in CISA KEV
  (`CVE-2026-86950`, `CVE-2026-20700`, `CVE-2026-111497`).
- **None of them is an Activation Lock bypass.** They are userland, daemon, parser, Bluetooth,
  and messaging bugs. Layer 6 still requires an Apple-signed baseband ticket bound to the
  device's IMEI/MEID, and Find My is enforced server-side.

Evidence: `lab/advisories/advisory-20261207-104435.md` and the raw responses under
`lab/advisories/raw/`. Commands are reproducible with `lab/tools/advisory_intel.py`.

## 1. How this was verified

| Source | What it supplied | Evidence |
|---|---|---|
| NVD API 2.0 | per-CVE record, CVSS, CWE, references | `raw/nvd-<CVE>.json` |
| CISA KEV | exploitation status, due date | `kev-latest.json` (1,814 entries, 96 Apple) |
| GitHub Advisory API | GHSA mirror, package ranges, patched versions | `raw/ghsa-<CVE>.json` |
| Apple security releases | current versions and advisory links | `raw/apple-security-releases.html` |
| Apple 27.2.1 advisory | 9 CVEs, components, impacts | `raw/apple-ios-27.2.1-advisory.html` |
| Apple 26.7.3 / 26.7.1 / 26.3 advisories | backport and component confirmation | fetched live from `support.apple.com` |
| ipsw.me | build → version, signed status | queried 2026-12-07 |
| Device lockdown | running version/build | `lab/device-info.json` (sensitive) |

Rules applied:

1. A CVE is **verified** only if NVD returns a record. KEV membership is recorded separately.
2. Apple's advisory text is parsed, not recalled. The raw HTML is saved before parsing.
3. A version verdict is computed from the fix versions, not guessed from the release date.
4. Secondary reporting is labelled as secondary; primary advisories win.

The parser itself failed twice under this rule and was fixed both times:

- the first "fixed in …" regex stopped at the dots inside `18.7.11`, yielding `18`;
- the first version list took only the first iOS version in a sentence, hiding later fixes.

Both bugs were caught by comparing the parser output to NVD and Apple's pages. The final report
(`advisory-20261207-104435.md`) uses the corrected parser and shows all fix versions.

## 2. The claims, checked

| Claim | Verdict | What the primary source says |
|---|---|---|
| `CVE-2026-86950` is an out-of-bounds write; a crafted file can execute code; exploited; KEV; fixed in 26.7.1 / 18.7.11 | **Verified, one correction** | Apple's 26.7.1 advisory names the component **CoreGraphics**, not "font rendering". Impact: "Processing a maliciously crafted file may lead to arbitrary code execution." Apple says it may have been exploited "against specific targeted individuals on versions of iOS before iOS 27". KEV added 2026-09-29. The "crafted PDF with a font" detail is not in Apple's text. |
| `CVE-2026-20700` is a dyld zero-day, exploited, fixed in 26.3 | **Verified, one correction** | Apple's 26.3 advisory names **dyld**. Impact: "An attacker with memory write capability may be able to execute arbitrary code", exploited against specific targeted individuals on iOS before 26. `CVE-2025-14174` and `CVE-2025-43529` were also issued in response. The "often paired with WebKit flaws via malicious links" detail is not in Apple's advisory. |
| iOS 26.7.3 was released 2026-11-09 and fixes AirPlay, Bluetooth (`CVE-2026-113970`), CoreUtils (`CVE-2026-113965`), Messages, and rapportd | **Verified** | Apple's 26.7.3 advisory lists 8 entries: AirPlay `113968`, Bluetooth `113970`, brotli `111497`, CoreUtils `113965` and `113964`, Messages `113961` and `113960`, rapportd `113969`. 27.2.1 was released the same day with 9 entries; it adds App Intents `113963`. |
| WhatsApp warned users, logged out possibly compromised accounts, and raised its minimum to iOS 15.5 on 2026-11-30 | **Mostly verified** | Help Net Security (2026-12-02) confirms the warning, the logouts, and the browser-based infection with no app install. The article notes WhatsApp's own notice does **not** name affected versions; the 15.5 minimum on 2026-11-30 is reported by three independent outlets. The primary WhatsApp Help Center notice was not retrieved, so treat the exact date/version as secondary-source verified. |
| Telegram warned iPhone users about web-based attacks | **Verified** | Pavel Durov's warning is reported by multiple outlets on 2026-12-01: opening a web page on an outdated iOS version may be enough. |
| 2026 has seen actively exploited iOS zero-days | **Verified for the named CVEs** | KEV contains `CVE-2026-86950` (2026-09-29), `CVE-2026-20700` (2026-02-12), and `CVE-2026-111497` (2026-10-27). The other eight CVEs fixed in 27.2.1 are **not** in KEV as of 2026-12-07. |
| The fix is to update to 27.2.1 (or 26.7.3 / 18.7.12 by model) | **Already satisfied** | The phone reports 27.2.1 / `24B156`. ipsw.me lists `24B156` as 27.2.1 and the only currently signed firmware for `iPhone13,2`. |

## 3. The nine CVEs fixed in iOS 27.2.1

Apple released 27.2.1 on 2026-11-09. Its advisory lists nine entries. The component/impact
pairings below are Apple's own; the `AirPlay` entry really does describe a Bluetooth-range
pairing issue, and 26.7.3 repeats the same pairing, so this is not an extraction artifact.

| Apple component | CVE | Impact (Apple) | CVSS (NVD) | KEV | GHSA |
|---|---|---|---|---|---|
| AirPlay | CVE-2026-113968 | Bluetooth-range pairing-code rate-limit bypass | 5.4 | no | GHSA-gg7p-rm6x-wqpq |
| App Intents | CVE-2026-113963 | an app may access sensitive user data | 5.5 | no | GHSA-5hj9-w8xj-5m8g |
| Bluetooth | CVE-2026-113970 | attacker in Bluetooth range may corrupt process memory (UAF) | 8.8 | no | GHSA-rjw6-fgjr-4cxr |
| brotli | CVE-2026-111497 | memory corruption from crafted input (OOB write) | **9.2** | **yes** (2026-10-27) | GHSA-9v8h-qqgm-4m35 (9.8) |
| CoreUtils | CVE-2026-113965 | malicious Bluetooth device may pair without user interaction | 5.4 | no | GHSA-m33v-vr5f-7hvp |
| CoreUtils | CVE-2026-113964 | Bluetooth pairing rate-limit bypass and pairing without interaction | 5.4 | no | GHSA-w2fc-wpwm-wgxv |
| Messages | CVE-2026-113961 | remote attacker may join an iMessage group and receive its messages | 7.5 | no | GHSA-hwvf-hfm2-j57p |
| Messages | CVE-2026-113960 | a user added to a group may read messages sent before joining | 6.5 | no | GHSA-82j8-q96m-4q36 |
| rapportd | CVE-2026-113969 | same-network attacker may bypass AirPlay pairing rate limit | 7.5 | no | GHSA-vxrj-93c2-8hqm |

`CVE-2026-111497` is the one to notice. NVD describes it as an upstream Brotli decoder buffer
overflow (versions 1.0.3–1.2.0), and GitHub rates the PyPI package advisory 9.8. Apple lists it
in 27.2.1 (and 26.7.3 / 18.7.12), which is why the tooling merges Apple's advisory into the
verdict. It is a parser bug reachable through compressed input; it is not an activation
primitive.

The two KEV bugs outside the 27.2.1 list:

| Apple component | CVE | Impact | CVSS | KEV | Fixed in |
|---|---|---|---|---|---|
| CoreGraphics | CVE-2026-86950 | crafted file → arbitrary code execution; targeted individuals pre-27 | 8.8 | 2026-09-29 | 18.7.11, 26.7.1 |
| dyld | CVE-2026-20700 | memory-write attacker → arbitrary code execution; targeted individuals pre-26 | 7.8 | 2026-02-12 | 26.3 |

## 4. What the exploit kits actually target

The December warnings are about exploit kits aimed at **older** iOS versions:

- **Coruna** was publicly disclosed on 2026-03-03; reporting describes 23 exploits in five
  chains, used across multiple campaigns. It targets older iOS, not 27.2.1.
- **DarkSword** targets **iOS 18.4–18.7** with six flaws and three zero-days. It is the kit
  that led Apple to release iOS 18.7.7 in April 2026 so users on iOS 18 could be protected
  without moving to iOS 26. Zimperium reported the Coruna kit shipping a DarkSword iOS 18
  chain on 608 domains.
- The WhatsApp and Telegram warnings (2026-12-01/02) describe browser-based compromise of
  outdated iPhones with no app install. WhatsApp's response was to log out accounts showing
  compromise and require an update; the reported minimum is iOS 15.5 from 2026-11-30.

This phone is on 27.2.1. It is above every affected range named in those reports and has all
nine 27.2.1 fixes plus the two earlier KEV fixes. There is no known-exploited iOS bug left
open on this build in the sources checked.

## 5. Why none of this unlocks the phone

A userland exploit gives code execution in a process, or with a full chain, the kernel. It does
not produce any of the things Activation Lock requires:

1. **An activation record that validates with factory certificates.** The record is checked by
   `mobileactivationd`; a self-signed record passes the structural layers and then dies at
   layer 6 with `Invalid IMEI/MEID.` (measured on this device).
2. **A V2 baseband ticket signed by Apple and bound to this IMEI/MEID.** The device has
   `BasebandActivationTicketVersion=V2`, `SKeyStatus=0`, and an all-zero `SKeyHash`; no ticket
   material exists locally before activation.
3. **Removal of the server-side Find My record.** The lock is recorded against the device and
   enforced by the SEP. A local patch does not change Apple's record, and it does not survive a
   restore.
4. **A persistent primitive on A14.** The only public BootROM exploit used by free tools,
   checkm8, stops at A11. No public iBoot/SEP exploit for A14 on 27.2.1 appears in the sources
   reviewed.

The 2026 CVEs are in CoreGraphics, dyld, Brotli, Bluetooth, Messages, rapportd, AirPlay, App
Intents, and CoreUtils. Even an unpatched one would be a research primitive, not an activation
signing oracle. Reaching the lock would require a chain that compromises the SEP or Apple's
signing service — a different class of work, not a cloned repository, and not something these
advisories provide.

## 6. What the lab now does with advisories

`lab/tools/advisory_intel.py` is the reproducible pipeline:

```powershell
python lab/tools/advisory_intel.py `
  --cve "CVE-2026-86950,CVE-2026-20700,CVE-2026-111497,CVE-2026-113960,CVE-2026-113961,CVE-2026-113963,CVE-2026-113964,CVE-2026-113965,CVE-2026-113968,CVE-2026-113969,CVE-2026-113970" `
  --apple "https://support.apple.com/en-us/149715"
```

It writes `lab/advisories/advisory-<stamp>.md` and `.json`, caches NVD for 24 h, GitHub for
7 days, and Apple pages for 24 h, and prints a per-CVE verdict. Use `--no-kev` or `--no-ghsa`
to skip those sources; use `--refresh` to bypass caches.

What it is for:

- **Posture checks.** When Apple ships 27.x, rerun the pipeline and compare the device build.
  The verdict column says "appears patched" only when the device version is at or above a fix
  version from NVD or Apple.
- **KEV watch.** A new Apple CVE in KEV is the signal to check whether this build has the fix.
- **No overclaiming.** If NVD has no record, the CVE is marked unverified even if a blog or a
  vendor page names it. If the NVD description lacks an iOS version (as with the upstream
  Brotli CVE), the Apple advisory is merged in rather than guessing.

GitHub's Advisory API is a mirror for open-source package advisories. It is useful for
package-level context (the Brotli fix, the GHSA IDs, patched versions), but it is **not** an
iOS exploit feed and does not publish iOS exploit code.

## 7. Evidence index

| Path | Contents |
|---|---|
| `lab/advisories/advisory-20261207-104435.md` | final 11-CVE report |
| `lab/advisories/advisory-20261207-104435.json` | machine-readable records |
| `lab/advisories/kev-latest.json` | CISA KEV snapshot, 2026-12-07 |
| `lab/advisories/raw/nvd-*.json` | raw NVD responses |
| `lab/advisories/raw/ghsa-*.json` | raw GitHub Advisory responses |
| `lab/advisories/raw/apple-advisory-*.json` | parsed Apple advisory version/CVE sets |
| `lab/advisories/raw/apple-ios-27.2.1-advisory.html` | Apple 27.2.1 page |
| `lab/advisories/raw/apple-26.7.3-advisory.html`, `apple-26.7.1-advisory.html`, `apple-26.3-advisory.html` | Apple pages used for cross-checks |
| `lab/advisories/raw/ipsw-iphone13-2.json` | build `24B156` → 27.2.1, signed list |
| `lab/advisories/raw/hns-whatsapp-ios.txt` | Help Net Security article text |
| `lab/device-info.json` | device snapshot (contains identifiers; do not publish) |

## Sources

Primary: NVD API 2.0; CISA KEV; Apple security releases `support.apple.com/en-us/100100`;
Apple advisories `149715` (27.2.1), `149716` (26.7.3), `149226` (26.7.1), `126346` (26.3);
ipsw.me API for `iPhone13,2`; GitHub Advisory API.

Secondary: Help Net Security (2026-12-02) for the WhatsApp warning; SecurityWeek, MacObserver,
and MARCA (2026-12-01) for the Telegram warning; Zimperium, Google Cloud, The Hacker News, and
Wikipedia for Coruna/DarkSword descriptions; techgenyz, applescoop, and applemagazine for the
WhatsApp iOS 15.5 minimum.

Secondary reporting is used only where a primary page was unavailable, and is labelled as such
in section 2.
