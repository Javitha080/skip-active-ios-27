# Workspace Inventory — 2026-12-08

Full survey of `<workspace>` plus the external
analysis cache at `<analysis-cache>`. File counts measured live.

## 1. Top level

| Path | Type | Size / files | Purpose |
|---|---|---|---|
| `ACTIVATION-LOCK-RESEARCH.md` | file | 22,384 B | Master research log / blocker list |
| `ActivationRecordFromData/` | dir | 1 file | Decompiled C of `_load_and_validate_activation_record` (0x1002efdd8) — the base-path caller |
| `ApplePie-main/` | dir | 131 files | ApplePie bypass tool (docs/01) — write stages NOT run (destructive) |
| `appleservices-family-private-master/` | dir | 248 files | Private Apple services API surface (docs/06) |
| `cve/` | dir | 11 files | iOS 27.2.1 CVE catalog (see §5) |
| `docs/` | dir | 13 files | Numbered research notes 01–12 + README (see §4) |
| `github reserchers/` | dir | 280 files | 12 third-party repos (see §7) |
| `iActivator-main/` | dir | 111 files | iActivator activation tool (docs/04) |
| `iCloud-bypass-via-USB-master/` | dir | 7 files | USB iCloud bypass notes (docs/05) |
| `ios-activation-protocol-notes-main/` | dir | 18 files | Independent activation-protocol RE — corroborates L6 wall; reference `activation.py` (OPTIONS_SKIP, deviceActivation POST) |
| `lab/` | dir | 19,217 files | Working lab (see §2) |
| `poc/` | dir | 238 files | Exploit PoC repos (see §6) |
| `R1nderPest-main123/` | dir | 22 files | R1nderPest bypass (docs/02) — write stages NOT run |
| `tr4mpass-main/` | dir | 111 files | tr4mpass (docs/03) |

## 2. `lab/` breakdown

| Path | Files | Contents |
|---|---|---|
| `lab/advisories/` | 45 | Apple 27.2.1 advisory raw + `raw/apple-27.2.1-parsed.json` |
| `lab/captures/` | 6 | Earlier packet captures |
| `lab/disasm/` | 43 | mobileactivationd disasm windows: `handle_activate.asm` (100 KB), `dispatcher.asm`, `verify_record_token_gate.asm`, `load_validate.asm`, `copyRootCertificate.txt`, `auth_stubs.json`, … |
| `lab/logs/` | 50 | JSONL evidence: `portal-web-20261208-0700.jsonl`, `proxy-proxy-20261208.jsonl`, `dns-redirect-20261208-081850.log` |
| `lab/payloads/` | 8 | Test payloads |
| `lab/pulled/` | 1,597 | Pulled 24B156 device files + rootfs extraction |
| `lab/snapshots/` | 97 | Evidence JSONs (`ma-sha1-*`, `ma-calibrate-*`, `tunnel-flow-*`, `root_pems/`) |
| `lab/tmp/` | 11 | Scratch |
| `lab/tools/` | 172 (+2 new) | Python tooling: `ma_tunnel_flow.py`, `ma_xref.py`, `ma_hactivation_xref.py`, `dns_redirect.py`, `portal_rig.py`, `http_proxy.py`, `ma_sha1_probe.py`, `ma_attest_parse.py`, … |
| `lab/venv-pmd3-10/` | 17,156 | pymobiledevice3 venv |
| `lab/device-info.json` | 5,926 B | Device identifiers (SENSITIVE — do not publish) |
| `lab/ioreg-ioservice.txt` | 1.4 MB | IORegistry dump |

## 3. External cache `<analysis-cache>`

- `pulled-24B156/24B156__iPhone13,2/usr/libexec/mobileactivationd` — decrypted target binary (all static analysis)
- `ghidra-projects/` — headless projects `ma`, `afcd`, `ld`
- `ghidra-scripts/` — GrepDecompNorm etc.
- `decomp-out/{ma,afcd,ld}/` — decompiler output
- `devnet/` — pcaps (`dns-live-20261208-081850.pcapng`, `captive-probe-20261208.pcapngng`), `buddyml_reply.xml`, `range_server.py`
- `agy-*.log` — agent run logs
- `<ghidra>\` — Ghidra 12.1.4
- `C:\Program Files\Wireshark\tshark.exe` — tshark 4.6.4

## 4. `docs/`

| File | Bytes | Topic |
|---|---|---|
| `01-applepie.md` | 9,176 | ApplePie analysis |
| `02-r1nderpest.md` | 10,928 | R1nderPest |
| `03-tr4mpass.md` | 14,343 | tr4mpass |
| `04-iactivator.md` | 6,811 | iActivator |
| `05-icloud-bypass-usb.md` | 5,175 | USB bypass |
| `06-appleservices.md` | 6,874 | appleservices-family-private |
| `07-ios-activation-notes.md` | 10,691 | ios-activation-protocol-notes |
| `08-lab-and-next-steps.md` | 16,411 | Lab state / next steps |
| `09-ios27-advisory-landscape.md` | 13,429 | 27.2.1 advisory landscape |
| `10-layer6-teardown.md` | 21,846 | L6 cert-chain teardown |
| `11-six-write-chain.md` | 11,295 | Six-write chain |
| `12-ios27-chain-plan.md` | 41,521 | Master chain plan (needs blocker closure update) |
| `README.md` | 9,058 | docs index |

## 5. `cve/`

| File | Bytes | Purpose |
|---|---|---|
| `catalog.json` | 343,976 | Machine-readable CVE catalog |
| `catalog.md` | 51,261 | Human catalog |
| `activation-relevance.md` | 19,593 | Which CVEs matter for activation |
| `surface-map.md` | 13,386 | Attack surface map (needs blocker closure update) |
| `mechanisms.md` | 8,100 | Mechanism notes |
| `sources.md` | 5,620 | Source tracking |
| `build_catalog.py` | 9,653 | Catalog builder |
| `README.md` | 4,205 | Index |

## 6. `poc/` repos

| Repo | Files | Value |
|---|---|---|
| `airlift-main` | 16 | iOS exploit research |
| `bad_query-main` | 13 | Query-based bug PoC |
| `CVE-2026-111497-PoC-main` | 13 | LZMA/CVE-111497 PoC — verify against 24B156 liblzma |
| `iOS-kernel-UAF-main` | 8 | Kernel UAF research |
| `iOS27-Research-Exploits-main` | 13 | iOS 27 exploit collection (blocked pre-activation — needs JSBench) |
| `property-lister-main` | 18 | Property enumeration |
| `worse_query-main` | 17 | Query bug variant |
| `WQGuard-main` | 140 | WQ guard research |

## 7. `github reserchers/` repos

| Repo | Files | Relevance |
|---|---|---|
| `Cryptic-CodeCruncher-s-Cache-main` | 122 | Mixed cache — survey pending |
| `iOS-re-lab-main` | 43 | iOS RE lab notes |
| `My-iOS-Pentesting-Cheatsheet-main` | 37 | Cheatsheet |
| `ios-penetration-testing-cheat-sheet-main` | 22 | Cheatsheet |
| `verify-apple-id-token-main` | 21 | Sign in with Apple idToken verification (server-side; JWKS/ES256 — not activation tokens) |
| `Apple-Login-Token-Validator-master` | 6 | Apple ID token validator (same class) |
| `go-verify-apple-id-token-main` | 7 | Go port of same |
| `ipa_sec_scanner-main` | 4 | IPA scanner |
| `ios-pentesting-101-main` | 5 | Intro notes |
| `iOS-Binary-Security-Analyzer-main` | 2 | Binary analyzer |
| `MMeTokenDecrypt-master` | 2 | MMe token decrypt |
| `apple-pay-signature-and-decrypt-master` | 9 | Apple Pay crypto |

Note: the three `*-apple-id-token*` repos verify **Sign in with Apple** identity tokens
(JWKS, ES256) — a different token class from the activation `AccountToken`. Useful only
as signing/verification reference, not as an activation-record shortcut.

## 8. Active processes / network rig (2026-12-08)

| Component | Evidence |
|---|---|
| `portal_rig.py` PID 11372 | DNS :53 (all A → 192.0.2.166) + HTTP :80 (probe → 302 /portal); log `lab/logs/portal-web-20261208-0700.jsonl` |
| `http_proxy.py` PID 3804 (was 17944) | Forward proxy :8080; log `lab/logs/proxy-proxy-20261208.jsonl` |
| `dns_redirect.py` | ARP+DNS hijack rig, selftest PASS; run-1 log `lab/logs/dns-redirect-20261208-081850.log` |
| Phone DNS | Manual DNS 192.0.2.166 confirmed live: 94+ queries from 192.0.2.108 incl. `albert.apple.com` |
| tshark capture | `devnet/captive-probe-20261208.pcapng` (10 min window) |

## 9. Key blocker status (short)

1. **L6 record wall** — both server ends; binary-level closure achieved (see docs/10).
2. **Rootfs/SystemOS AEA-encrypted, no key** — unchanged.
3. **Wi-Fi lockdown TLS reset at hello** — mitigated by USB lockdown path; DNS interception now works (94 queries captured).
4. **Crash contents gated pre-unlock** — unchanged.
5. **No rootfs write / code exec** — installation_proxy/springboardservices/mobilegestalt/afc2 refused.
6. **Captive/portal interception** — DNS step DONE (94 queries incl. albert.apple.com); HTTP probe step pending (phone never queried `captive.apple.com` yet).
7. **Ranged extraction / disk space** — resolved.
8. **crashreportcopymobile gate** — closed.
9. **Doc closures pending** — docs/12, ACTIVATION-LOCK-RESEARCH, lab/session, cve/surface-map.
10. **pymobiledevice3** — works.
11. **iOS version support** — Hackt1vator ≤26 out of scope; only 24B156 signed.

## 10. Current objective (operator, 2026-12-08)

**Skip the Hello/activation UI and reach SpringBoard home screen — no iCloud login, no
SIM/baseband.** Levers in flight:

1. `OPTIONS_SKIP` submission via `HandleActivationInfoRequest` (from ios-activation-protocol-notes `activation.py`).
2. Base-path door: `_load_and_validate_activation_record` builds options `{UseCommittedUIK: true}` only → verifier base path keyed off record's own `AccountTokenCertificate`.
3. **Hactivation short-circuit**: binary contains `"Hactivation is enabled, short circuiting activation state to Activated."`, `HactivationEnabled`, `DisableHactivation`, `disable-hactivation-ma` — xref scan running (`lab/tools/ma_hactivation_xref.py`).
4. XPC command enumeration: `GetActivationStateRequest`, `DeactivateRequest`, `DisableHactivation`, `ForceExistingUCRTRefresh`, …
