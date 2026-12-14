# 02 — R1nderPest

```
Path:      R1nderPest-main123/R1nderPest-main
Language:  Python 3.x / PyQt5
Size:      ~1.9k LOC (single file 1604 lines)
Target:    A12+ iPhones/iPads, iOS 16/17/18/26 (claimed)
Status:    DEAD on 27.2.1 — service alive but has no 27.2.1 profile; AFC write denied
```

## 1. What it claims

"Free and open-source A12+ Activator", supporting iPhone XR/XS through 17 Pro Max and iPads,
iOS 16, 17, 18 and 26 (`README.md:1-23`). Windows 10/11, 3uTools, iTunes. It is the predecessor
of ApplePie, by the same author lineage (ZeroxDev).

## 2. What it actually is

A PyQt5 desktop application built from a Qt Designer `.ui` file, with all logic bolted onto the
generated `Ui_MainWindow` class. Unlike ApplePie, it does **not** build payloads locally: it asks
a hard-coded third-party PHP endpoint for three stage URLs, downloads them, and deploys stage 3.

## 3. Architecture

| Region | Lines | Role |
|---|---|---|
| Banner/imports/globals | 1–57 | `api_url`, hard-coded install paths, patterns |
| `Ui_MainWindow` | 58–457 | Generated PyQt UI (buttons, log widget, progress bar) |
| Device helpers | 458–645 | `ideviceinfo`, `idevicediagnostics`, reboot, syslog, GUID extraction |
| Legacy GUID subsystem | 646–1022 | `_curl_download`, manual/enhanced GUID search, tracev3 parsing |
| Server API | 1023–1072 | `get_all_urls_from_server`, `preload_stage` |
| `Hacktivating` | 1073–1431 | Full deployment pipeline |
| UI helpers | 1432–1471 | popups, progress |
| `SearchingForDevices` | 1472–1578 | device scan loop |
| `retranslateUi` | 1579–1604 | Generated UI text |

There is no test suite. The Qt UI class and the engine methods live in the same file.

## 4. End-to-end flow

```
start → PyQt window → SearchingForDevices
  └─ ideviceinfo → ProductType / iOS / Serial / ActivationState

Unlock
  ├─ GUID: manual input, or get_guid_auto() from the logarchive
  ├─ GET http://194.99.21.156:8001//get2.php?prd=…&sn=…&guid=…&ver=…
  │     → JSON {links: {step1_fixedfile, step2_bldatabase, step3_final}}
  ├─ preload all three URLs with curl -k
  ├─ download stage3 to downloads.28.sqlitedb
  ├─ pymobiledevice3.exe afc push → /Downloads/downloads.28.sqlitedb
  ├─ delete iTunesMetadata.plist, asset.epub, .ext, WAL/SHM
  ├─ reboot #1
  ├─ wait 50 s
  ├─ copy /iTunes_Control/iTunes/iTunesMetadata.plist → /Books/
  ├─ reboot #2
  ├─ copy back
  ├─ wait 40 s
  └─ reboot #3
```

`Hacktivating` starts at `new_r1nderpest.py:1077`. The server request is at `:1023-1043`; stage
preload at `:1045-1064`; push at `:1259-1276`; metadata copy at `:1343-1360`.

## 5. The remote payload service — measured

This is the most important difference from ApplePie. `api_url` is:

```python
self.api_url = "http://194.99.21.156:8001//get2.php"
```

The client sends the device's product type, serial, GUID and iOS version, and receives three
URLs. Probed on 2026-12-07 with a **synthetic** serial and GUID (no real identifiers sent):

| `ver=` | HTTP | Result |
|---|---|---|
| `27.2.1` | 500 | `{"success":false,"error":"Plist not found"}` |
| `26.1` | 200 | three links, plus a `debug` path |
| `18.7.2` | 200 | three links |

The `debug` field exposes the server's logic:

```json
{"plist_used": "/home/R1nderpestNewServer/server/public/Maker/iPhone13-2/26.1/com.apple.MobileGestalt.plist",
 "plist_size": 10404}
```

It is a **directory per product type and iOS version**, not a per-device generator. There is no
27.2.1 directory, which is why the request 500s.

### 5.1 The payloads are static templates

Two requests at `ver=26.1` with different serial/GUID pairs return different URL hashes, which
looks like per-device generation. It is not. Comparing the downloaded artifacts:

- **Stage 1** (`fixedfile`, a ZIP): the stored `Caches/com.apple.MobileGestalt.plist` is
  byte-identical between requests (`sha256 4ab52842…`, 10 404 B). Only the ZIP timestamp differs.
- **Stage 2** (`belliloveu.png`, a `BLDatabaseManager.sqlite`): only `ZURL` differs.
- **Stage 3** (`apllefuckedhhh.png`, a full `downloads.28.sqlitedb`): only `asset.url` and
  `asset.local_path` differ; the latter contains the caller-supplied GUID.

So the "per-device payload" is three string substitutions, not personalisation.

### 5.2 The cache is for a different build and region

The 78 `CacheExtra` values identify it exactly: `23B85` (iOS **26.1**, released 2025-11-03),
`iBoot-13822.42.2`, region `LL/A`, model `A2403` (US iPhone 12). This phone is `KH/A`, part
`MJNP3`, build `24B156`. The SoC (`t8101`, A14), product type (`iPhone13,2`) and hardware model
(`D53gAP`) **match** — the directory is keyed to this product type. The OS build and region do
not, and the plist carries a fixed donor `CacheUUID CEEA7316-5800-454A-AA6A-834513AAC59B`.

### 5.3 Consequences

- **Privacy:** the device serial, GUID and iOS version leave the PC and go to a host the user
  does not control, over plain HTTP.
- **Integrity:** the payloads are fetched with `curl -k` (`:656-669`); TLS verification is
  disabled and the endpoint is HTTP anyway. A compromised server can serve arbitrary files that
  are pushed to the phone.
- **Availability:** the service is alive but has no profile for this build, so it is useless here
  even though it responds.

ApplePie's local port fixes all three; its `data/` templates are the same SQL dumps.

### 5.4 The exploit primitive in the served payload

The payload is a **two-hop chain**. Stage 2 (`belliloveu.png`, a `BLDatabaseManager.sqlite`)
carries the traversal:

```
ZBLDOWNLOADINFO.ZDOWNLOADID
  = ../../../../../../private/var/containers/Shared/SystemGroup/
    systemgroup.com.apple.mobilegestaltcache/Library
ZBLDOWNLOADINFO.ZPLISTPATH = /private/var/mobile/Media/iTunes_Control/iTunes/iTunesMetadata.plist
ZBLDOWNLOADINFO.ZURL       = http://194.99.21.156:8001/firststp/<hash>/fixedfile
ZBLDOWNLOADINFO.ZASSETPATH = /private/var/mobile/Media/Books/asset.epub
```

`ZPLISTPATH` is the normal metadata path, not the traversal; the traversal is `ZDOWNLOADID`.

Stage 3 (`apllefuckedhhh.png`, a full `downloads.28.sqlitedb`) has **four** assets:

| row | `url` | `local_path` |
|---|---|---|
| 0 | `2ndd/<hash>/belliloveu.png` | `…/SystemGroup/<GUID>/Documents/BLDatabaseManager/BLDatabaseManager.sqlite` |
| 1 | `badfile.plist` | `…/BLDatabaseManager/BLDatabaseManager.sqlite-shm` |
| 2 | `badfile.plist` | `…/BLDatabaseManager/BLDatabaseManager.sqlite-wal` |
| 3 | `badfile.plist` | `/private/var/mobile/Media/iTunes_Control/iTunes/iTunesMetadata.plist` |

Rows 1–2 overwrite the SQLite sidecars, discarding the daemon's WAL for the old database.
`badfile.plist` (1936 B) is a plausible iTunesMetadata document whose last key is another
traversal:

```
asset-url = ../../../../../../private/var/containers/Shared/SystemGroup/
            systemgroup.com.apple.mobilegestaltcache/Library
```

The expected sequence: host writes stage 3 to `/Downloads` over AFC → `itunesstored` pulls stage 2
into the Books `BLDatabaseManager` and `badfile.plist` into `iTunesMetadata.plist` → the client
copies that plist to `/Books` → `bookassetd` fetches the EPUB (`ZURL`) and unpacks it along
`asset-url`/`ZDOWNLOADID` into the MobileGestalt cache `Library`. Stage 1's ZIP contains
`Caches/com.apple.MobileGestalt.plist`, i.e. it is built to land at
`Library/Caches/com.apple.MobileGestalt.plist`.

The carrier is a free iBooks title (`"Cartas de Amor a la Luna"`, `salableAdamId=765107106`,
`ZSTATE=2`). The host-side writes are three AFC operations; the privileged work is plain-HTTP
fetches done by the phone.

The exact daemon semantics are inferred from the record layout — they are closed-source and were
not decompiled. Every field, URL and traversal quoted above is present in the payloads verbatim.
The full field map and the transport measurement are in
[11-six-write-chain.md](11-six-write-chain.md).

## 6. Hard-coded paths and Windows assumptions

The deployment calls:

```python
C:/R1nderPest/dependencies/pymobiledevice3.exe
C:/R1nderPest/libimobiledevice/idevicediagnostics.exe
```

If the repo is not installed at `C:\R1nderPest`, those calls fail. The `verify_dependencies()`
method (`:713`) picks `ifuse` or the shim, and `mount_afc()`/`unmount_afc()` exist but the main
path uses the shim. This is brittle compared with ApplePie's module-level
`pymobiledevice3` API.

## 7. GUID discovery

`get_guid_auto()` (`:620`) reboots, collects a syslog archive, and greps for the
`BLDatabaseManager` path to find the container GUID. `get_guid_enhanced()` (`:914`) and
`get_guid_auto_with_retry()` (`:993`) are older variants; the same tracev3 parsing block
(`:763-1022`) is largely dead code, later removed from ApplePie.

## 8. What is live vs dead

| Piece | Status |
|---|---|
| PyQt UI, device detection, GUID extraction | LIVE |
| Remote `get2.php` service | ALIVE, but version-keyed; returns 500 for 27.2.1 |
| Stage download with `curl -k` | LIVE but insecure |
| AFC push, reboot choreography | LIVE |
| Crafted DB processing on 26.3+ | **DEAD** |
| Activation on 27.2.1 | **DEAD** |

## 9. Code quality and security observations

- **No tests.** No CI, no fixtures, no offline mode.
- **Third-party dependency at runtime** with device identifiers in the query string.
- **TLS verification disabled** in `_curl_download` and in the URL probe.
- **Hard-coded absolute paths** (`C:/R1nderPest/...`) make the tool non-portable.
- **Generated UI code** mixed with business logic; the class is a god object, like ApplePie's
  engine, but with less separation (no Flask bridge, no state schema).
- **Dead code:** the enhanced GUID subsystem and tracev3 parser are unreachable from the main
  flow.
- **No integrity checks** on downloaded stages before pushing them to the device.

## 10. What is worth reusing

- The clearest example of the full deployment sequence in the collection, with line-level
  logging at each step.
- The GUID search heuristics (`BLDatabaseManager` proximity, confidence scoring) are more
  elaborate than ApplePie's final implementation.
- The `get2.php` response shape (`step1_fixedfile`, `step2_bldatabase`, `step3_final`) documents
  how the original payload service was structured.

## 11. Verdict for your iPhone 12

Same vector as ApplePie, older code, plus a remote dependency. The VPS is **alive** — that was
tested — but it has no profile for 27.2.1, so the tool stops at its first request. Even with a
profile, the chain needs an AFC write into `/Downloads`, which this build denies, and the
payload targets a Books downloader that stopped acting on these records at 26.3. The one payload
it does serve (`26.1`) is a static US-unit cache, not a per-device dump. Layer 6 is not
addressed anywhere in the payload.

There is nothing here to run. The full call-chain and payload analysis is in
[10-layer6-teardown.md](10-layer6-teardown.md).
