# 01 — ApplePie

```
Path:      ApplePie-main/ApplePie-main
Language:  Python 3.11+ / Flask / JavaScript
Size:      ~3.4k LOC (engine 1552, webui 209, tests ~1.6k)
Target:    A12+ iPhone/iPad, iOS 16 → 26.1 (claimed)
Status:    DEAD on iOS 27.2.1 — vector removed, support check still says "Supported"
```

## 1. What it claims

A free, local, open-source Activation Lock bypass for A12 and newer devices. No PHP, no VPS: the
PC builds three payload stages, serves them over the LAN, pushes one file over AFC, and reboots
the phone three times. The README says iOS re-reads a MobileGestalt cache and a Books/iTunes
metadata database during activation, and that ApplePie tricks it into treating the locked device
as activated (`README.md:25-37`).

## 2. What it actually is

A Windows desktop tool with a Flask web UI. The engine is one god-object class
(`ApplePieEngine`) in `new_applepie.py`; `webui.py` is a thin JSON bridge; `web/` is the browser
UI. The actual exploit is not in the Python — it lives in the two crafted SQLite dumps and the
EPUB-shaped ZIP that the Python assembles around them.

## 3. File map

| File | Role |
|---|---|
| `new_applepie.py` | Engine: device scan, GUID discovery, payload build, HTTP server, AFC, reboots |
| `webui.py` | Flask bridge, 15 routes, state passed by reference |
| `web/index.html`, `app.js`, `style.css`, `pages.html` | Browser UI; polls `/api/status` every 800 ms |
| `data/downloads.28.png` | Stage-3 SQL dump (text, despite the `.png` name) |
| `data/BLDatabaseManager.png` | Stage-2 SQL dump |
| `data/badfile.plist` | Served to the device at `/badfile.plist` |
| `data/Maker/<ProductType>/…/com.apple.MobileGestalt.plist` | 54-device gestalt library (5 version dirs) |
| `bin/libimobiledevice/` | `ideviceinfo.exe`, `idevicediagnostics.exe` + DLLs |
| `bin/dependencies/unifiedlog_iterator.exe` | Parses the syslog archive to find the GUID |
| `test_webui.py`, `test_webui_live.py`, `test_webui_pages.py` | 40 unit / 28 live / 7 page tests |

## 4. End-to-end flow

```
start
  └─ ApplePieEngine() → get_local_host() → start()
       ├─ SearchingForDevices (daemon thread)   ideviceinfo every ~6 s
       └─ webui.serve() on 8080–8084            browser UI

intro gate: iTunes + 3uTools + Python deps + firewall 8001
  └─ user cannot close until all checks pass

Unlock
  └─ check_requirements()
       ├─ device connected
       ├─ is_device_supported(prd, ver)          ← see §6
       ├─ payload server starts + self-GET
       └─ LAN reachability

Hacktivating (thread)
  1. probe device, read ProductType / SerialNumber / iOS
  2. GUID = argv[1] if it does not start with "-", else get_guid_auto()
  3. generate_payloads(prd, guid, sn, ver)      ← §5
  4. push /Downloads/downloads.28.sqlitedb      (AFC)
  5. delete stale iTunesMetadata.plist, asset.epub, WAL/SHM
  6. reboot #1
  7. wait 50 s
  8. copy /iTunes_Control/iTunes/iTunesMetadata.plist → /Books/
  9. reboot #2
 10. copy /Books/iTunesMetadata.plist → /iTunes_Control/iTunes/
 11. wait 40 s ("waiting for bookassetd")
 12. reboot #3
 13. "Done! Activate your device as usual."
```

The full pipeline is `Hacktivating()` at `new_applepie.py:1104`; deployment at `:1205-1267`.
Every failure path clears `busy` in a `finally` (`:1274-1277`), so the UI no longer freezes.

## 5. The three payload stages

`generate_payloads()` at `:999`:

**Stage 1 — fake EPUB** (`:1030-1045`)

```
firststp/<rand>/fixedfile        ZIP
  Caches/mimetype                "application/epub+zip" (STORED)
  Caches/com.apple.MobileGestalt.plist   chosen for the device/iOS
```

The ZIP is renamed `fixedfile` and served over HTTP. It is EPUB-shaped so the Books/asset
pipeline accepts it.

**Stage 2 — Books database** (`:1047-1057`)

`BLDatabaseManager.png` is SQL text. The token `KEYOOOOOO` is replaced with the stage-1 URL, the
text is executed into a real SQLite DB, and the result is renamed `belliloveu.png`.

**Stage 3 — Downloads database** (`:1059-1084`)

`downloads.28.png` is SQL text. Three substitutions:

- `https://google.com` → stage-2 URL
- `GOODKEY` → the device's SystemGroup GUID
- any `http(s)://…/badfile.plist` → `http://<pc>:<port>/badfile.plist`

Then it is built into `downloads.28.sqlitedb` and renamed `apllefuckedhhh.png`. The build refuses
to continue if the old `194.99.21.156` URL survives (`:1074-1076`).

The intended chain: the device's asset daemon reads stage 3 from `/Downloads/`, fetches stage 2
from the LAN, fetches stage 1, and unpacks the gestalt cache — a file write outside the app
sandbox. The Python does not implement the parsing bug; it only supplies the files that trigger
it. That is why the vector is version-dependent.

## 6. Why it will still say your iPhone 12 is supported

`is_device_supported()` (`:887`) is:

```python
return self._resolve_gestalt(prd, ver)[0] is not None
```

`_resolve_gestalt()` (`:844`) tries: exact version → generic dump → **nearest version** (numeric
distance). `iPhone13,2` ships only a generic dump
(`data/Maker/iPhone13-2/com.apple.MobileGestalt.plist`), so for `ver="27.2.1"` step 2 succeeds
and the function returns `True`. The UI then shows:

```
iOS Version: 27.2.1, Supported
```

The README's "iOS 16 → 26.1" is documentation, not an enforced gate. The code has no upper bound.
On your phone this means the tool would run the entire pipeline — three reboots, file pushes —
and then report "Done", while the device stays locked. **Do not interpret "Supported" as evidence
that it can work.**

## 7. GUID discovery

`get_guid_auto()` (`:386`) is the interesting part:

1. Reboot the device.
2. Collect a syslog archive (`syslog collect`) with `pymobiledevice3`.
3. Stream the archive through `unifiedlog_iterator.exe`.
4. Search for the `BLDatabaseManager` container path and extract the 8-4-4-4-12 GUID that owns
   it (`extract_guid_from_archive`, `:302`).

The GUID is the Books container identity, not a secret. It is needed because the crafted
Downloads DB references the container by GUID. If the search fails, the UI tells you to erase
with Apple Configurator and retry; you can also pass a known GUID on the command line.

## 8. What is live vs dead

| Piece | Status on 27.2.1 |
|---|---|
| Device detection, lockdown info | LIVE |
| GUID discovery from logarchive | LIVE (device still emits logs) |
| Payload generation, local HTTP server | LIVE (builds files) |
| AFC push to `/Downloads/` | LIVE (AFC is exposed, media-only) |
| Crafted DB processing by `bookassetd` | **DEAD** — iOS 26.3 live testing shows the DBs are written but not processed; 27.2.1 is later |
| Gestalt cache write / activation | **DEAD** |
| "Supported" claim | False positive by design |

The repo's own audit (`CLAUDE.md`) records the 26.1 test target and the local adaptation. The
`tr4mpass/26.3-vulnerability.md` matrix is the closest live evidence for the vector's death.

## 9. Code quality and security observations

- **No authentication anywhere.** The Flask UI and the payload server bind `0.0.0.0`; anyone on
  the same LAN can fetch the staged files or POST `/api/unlock`. The CSS contains a "lock / auth
  overlay" style, but `webui.py` has no auth routes.
- **Test drift.** `test_webui.py` contains an `AuthAPITest` that expects `webui._auth_lock` and
  `/api/auth/status`; the shipped `webui.py` has neither. Running the suite (with a stub `art`
  module) gives **40 tests, 37 pass, 1 failure, 2 errors** — the failures are all the missing auth
  layer, not device logic.
- **Stringly-typed global state.** `web_state` is a plain dict with ~19 keys; the only schema is
  the test file. Renaming a key breaks engine → Flask → browser silently.
- **Flask development server** is used as the production UI server.
- **Bundled binaries without hashes.** `bin/` is git-tracked with no SHA-256 manifest.
- **Template coupling.** The stage-3 SQL depends on literal tokens (`GOODKEY`,
  `https://google.com`, the badfile URL). Editing the dump without updating the replacements
  silently breaks payload generation.
- **Privacy.** The original template embedded a third-party VPS (`194.99.21.156`); the local build
  patches it, but the string is still in the data file and in R1nderPest's runtime path.

## 10. What is worth reusing

- The three-stage payload builder is a clean example of generating a version-specific asset
  bundle from a generic template.
- The GUID discovery pipeline (logarchive + UnifiedLog iterator) is a real technique for finding
  container IDs on a locked device.
- The AFC choreography (push, delete stale WAL/SHM, reboot, copy metadata, reboot) documents how
  the Books/Downloads state machine was expected to behave.
- The `_sqlite_from_dump` approach shows how to keep a payload as readable SQL text instead of a
  binary blob.

## 11. Verdict for your iPhone 12

The phone is A14 / 27.2.1. The asset daemon that this tool depends on no longer processes the
crafted databases (confirmed on 26.3, later builds unchanged). The tool would reboot the phone
three times and change nothing. Its "Supported" badge is a data-presence check, not a
compatibility guarantee.
