# 11 — The six-write chain, verified field by field

```
Scope:     R1nderPest-main123/R1nderPest-main  (client + get2.php payloads)
Artifacts: lab/payloads/r1nderpest-26.1/       (fixedfile, belliloveu.png,
                                                apllefuckedhhh.png, badfile.plist)
Method:    code read at the cited lines, SQLite/plist dissection, and a
           writability matrix on the three host-side target paths
Device:    iPhone13,2 / A14 / iOS 27.2.1 (24B156), state Unactivated
Result:    the chain is real and correctly described, with three corrections.
           It cannot land a single byte on this build.
```

The chain in the operator's message is the most accurate description of the R1nderPest/ApplePie
vector produced so far. This document checks each of the six writes against the code and the
served artifacts, records the three places the description does not match the bytes, and ends
with the transport measurement that decides the question.

## 1. The six writes — claim vs evidence

| # | Write | Performed by | Evidence | Verdict |
|---|---|---|---|---|
| 1 | GUID harvest from syslog near `BLDatabaseManager` | client | `new_r1nderpest.py:620` `get_guid_auto()` → `:554` `extract_guid_from_archive()` → `unifiedlog_iterator.exe`, filters `BLDB_PATTERNS_UPPER`, retries 3× | confirmed |
| 2 | Stage 3 → `/Downloads/downloads.28.sqlitedb` | client, AFC | `:1259` target, `:1275-1276` `afc rm` + `afc push` | confirmed in code, **blocked at transport** |
| 2b | `preload_stage()` fetches all three URLs, installs only stage 3 | client | `:1200-1207` preload loop, `:1220` stage-3 download | confirmed |
| 3 | `itunesstored` writes `BLDatabaseManager.sqlite` | iOS daemon | stage-3 `asset` row 0: `url` = `2ndd/<hash>/belliloveu.png`, `local_path` = `SystemGroup/<GUID>/Documents/BLDatabaseManager/BLDatabaseManager.sqlite` | confirmed in payload |
| 4 | `itunesstored` writes `iTunesMetadata.plist` | iOS daemon | `asset` rows 1–3: `url` = `badfile.plist`; row 3 `local_path` = `/private/var/mobile/Media/iTunes_Control/iTunes/iTunesMetadata.plist` | confirmed in payload |
| 4b | copy that plist to `/Books/iTunesMetadata.plist` | client, AFC | `:1343-1344` src/dst, `:1374` `afc_copy(src, dst_books)` | confirmed in code, **blocked** |
| 5 | `bookassetd` downloads the EPUB and unpacks it into the gestalt cache | iOS daemon | stage-2 `ZDOWNLOADID` traversal + `ZURL`; stage-1 ZIP entries `Caches/mimetype`, `Caches/com.apple.MobileGestalt.plist`; `badfile.plist` `asset-url` traversal | confirmed in payload; daemon behaviour inferred |
| 6 | copy back to `/iTunes_Control/iTunes/`, reboot | client, AFC | `:1397` `afc_copy(dst_books, src)`, `:1408` 40 s wait, `:1411` `reboot_device()` | confirmed in code, **blocked** |

The tool's own success text at `:1418` is *"Done! Activate your device as usual."* — the design
never claims to activate the device. It configures it and hands it back to Apple.

## 2. What the artifacts actually contain

### 2.1 Stage 2 — `belliloveu.png`, the `BLDatabaseManager.sqlite`

One row in `ZBLDOWNLOADINFO`:

```
ZSTATE            2
ZSTOREIDENTIFIER  765107108
ZASSETPATH        /private/var/mobile/Media/Books/asset.epub
ZPLISTPATH        /private/var/mobile/Media/iTunes_Control/iTunes/iTunesMetadata.plist
ZDOWNLOADID       ../../../../../../private/var/containers/Shared/SystemGroup/
                  systemgroup.com.apple.mobilegestaltcache/Library
ZURL              http://194.99.21.156:8001/firststp/<hash>/fixedfile
ZCLIENTIDENTIFIER 4GG2695MJK.com.apple.iBooks
ZCOLLECTIONTITLE  Cartas de Amor a la Luna
ZBUYPARAMETERS    productType=PUB&price=0&salableAdamId=765107106&...
```

### 2.2 Stage 3 — `apllefuckedhhh.png`, `downloads.28.sqlitedb`

Four `asset` rows, all `is_external=1`, `retry_count=6`, `timeout_interval=60.0`:

| row | `url` | `local_path` |
|---|---|---|
| 0 | `2ndd/<hash>/belliloveu.png` | `…/SystemGroup/<GUID>/Documents/BLDatabaseManager/BLDatabaseManager.sqlite` |
| 1 | `badfile.plist` | `…/BLDatabaseManager/BLDatabaseManager.sqlite-shm` |
| 2 | `badfile.plist` | `…/BLDatabaseManager/BLDatabaseManager.sqlite-wal` |
| 3 | `badfile.plist` | `/private/var/mobile/Media/iTunes_Control/iTunes/iTunesMetadata.plist` |

Rows 1–2 are the interesting ones: they overwrite the SQLite sidecar files, which discards any
WAL content the daemon held for the old database. Rows 0 and 3 do the two meaningful writes.

The matching `download` rows are copied from a music purchase (`artist_name=Iminam`,
`collection_name=Enemy`, `duration_in_ms=217966`, `is_explicit=1`) while `kind=ebook`. The record
is internally inconsistent; only `asset.download_id` and `kind` appear to matter.

### 2.3 `badfile.plist`

1936 bytes, plain XML plist, a plausible iTunesMetadata document ending in:

```
asset-url  ../../../../../../private/var/containers/Shared/SystemGroup/
           systemgroup.com.apple.mobilegestaltcache/Library
```

This is the traversal the Books downloader is asked to resolve when it unpacks the EPUB.

### 2.4 Stage 1 — `fixedfile`

A ZIP with exactly two entries:

```
Caches/mimetype                          20 B   stored
Caches/com.apple.MobileGestalt.plist  10 404 B   deflated
```

Top-level keys: `CacheData`, `CacheExtra`, `CacheUUID`, `CacheVersion`.

- `CacheExtra` has **78** entries: identity and capability values.
- `CacheUUID` is fixed: `CEEA7316-5800-454A-AA6A-834513AAC59B`.
- `CacheData` is 6 210 opaque bytes, 852 non-zero, no printable strings, no activation content.
- Identity values: `iPhone13,2` (×10), `D53gAP` (×9), `A2403`, `LL/A`, `23B85`,
  `iBoot-13822.42.2`, `t8101`, `mav20`, `arm64e`, `iPhone 12`.

There is no `ActivationState`, no ticket, no `FairPlayKeyData`, no `RKCData`, and no account
material anywhere in the 78 keys or the 6 210-byte blob.

## 3. Three corrections to the description

**3.1 The served cache is for this model, not an iPhone13,4.** The operator's message says
`iPhone13,4`, board `D54pAP`. The artifact served for `prd=iPhone13,2` is `iPhone13,2` / `D53gAP`
throughout — the same model as this phone. `Maker/iPhone13-4/…` exists on the server as a
different product-type directory and is never served for `prd=iPhone13,2`. The real mismatches
are the OS build (`23B85` vs `24B156`) and the region (`LL/A` vs `KH/A`), plus the fixed donor
`CacheUUID`.

**3.2 `ZPLISTPATH` is not the traversal.** It points at
`/private/var/mobile/Media/iTunes_Control/iTunes/iTunesMetadata.plist`, i.e. the file the chain
wants written. The traversal is `ZDOWNLOADID` in stage 2 and `asset-url` in `badfile.plist`, both
ending at `systemgroup.com.apple.mobilegestaltcache/Library`.

**3.3 `get2.php` is a template engine, not a per-device generator.** It substitutes the GUID into
stage 3 (verified: `00000000-…` vs `11111111-…` between two synthetic requests), injects the
stage-1 and stage-2 URLs, and serves stage 2/3 from SQL dumps. Stage 1 — the actual payload — is
a static file at `Maker/<ProductType>/<version>/com.apple.MobileGestalt.plist`: byte-identical
(`sha256 4ab52842…`) between two different serial/GUID pairs. Only the ZIP's DOS timestamp moves.

## 4. The gate that stops it here

Every host-side write in the chain was tested on 2026-12-07 against the live phone, on the exact
target paths, with a 32-byte payload:

| Target path | create | content write | resulting size | delete |
|---|---|---|---|---|
| `/Downloads/lab-matrix.bin` | OK | `ConnectionTerminatedError` | 0 B | `PERM_DENIED` |
| `/Books/lab-matrix.bin` | OK | `ConnectionTerminatedError` | 0 B | `PERM_DENIED` |
| `/iTunes_Control/iTunes/lab-matrix.bin` | OK | `ConnectionTerminatedError` | 0 B | `PERM_DENIED` |

This is stronger than the earlier finding. It is not only write 2 that fails: **writes 4b and 6
fail the same way**, at the same gate, on the same build. The gate is
`__AFCActivationStateAllowsOperationOnPath` (`0xE800400A`, `server.c:2278` → `0xE8004002`,
`afc.c:116`): the device creates the directory entry, then refuses any data on it because the
device is `Unactivated`. The device state was re-read after the matrix and is still `Unactivated`.

The 0-byte probe files left in `/Downloads` and `/Books` by these tests cannot be removed through
AFC (`PERM_DENIED`); they are inert and the chain never reads them.

The other two stops remain:

- **No 27.2.1 profile.** `ver=27.2.1` → HTTP 500 `Plist not found`. The served cache is build
  `23B85` (iOS 26.1) with a fixed donor `CacheUUID`; a cache from another build is not this
  device's cache.
- **The vector was already inert at 26.3.** The project's own `26.3-vulnerability.md:80` records
  AFC writes of `downloads.28.sqlitedb` as *"written, not processed"*.

## 5. What the endpoint is, and what it is not

The endpoint of the chain is a **device-configuration cache**, not an activation record:

- 78 `CacheExtra` entries describing model, board, SoC, region, build, display, GPU, and
  capability flags;
- a fixed `CacheUUID` belonging to the donor device;
- an opaque 6 210-byte `CacheData` blob with no strings and no activation material.

Nothing in the payload can change what `mobileactivationd` answers. That daemon's state was
measured directly: `Unactivated`. Apple's `deviceActivation` endpoint returns a 43 KB
`application/x-buddyml` Setup Assistant document, not a record (`docs/10-layer6-teardown.md`,
§2.6). A configuration cache does not intersect that decision.

So the chain can, at most, make the device *report* a different set of capabilities. It cannot
make it activated, and it cannot make Setup Assistant skip the Apple activation step. The
client's own final message — *"Activate your device as usual"* — is accurate about what the tool
does and does not do.

## 6. What would have to be true for this chain to work on this phone

Four conditions, all required, none present:

1. **A content-write primitive into the media partition from an unactivated device.** The
   activation-state path policy is the measured blocker on all three target paths. That is a
   vulnerability in AFC/house_arrest, not a missing flag.
2. **A `27.2.1` cache for `iPhone13,2`** with a `CacheUUID` the phone will accept. The server has
   no such profile; it serves `23B85`.
3. **Daemons that still act on injected store databases.** The project's 26.3 test says they do
   not; 27.2.1 is later.
4. **An endpoint that can express activation.** The payload cannot; it is a capability cache.

Even 1–3 together would only give a device that misreports its configuration. Condition 4 is a
different attack against a different component, and it is the layer-6 problem this workspace
already measured.

## 7. Verdict

The chain is real, well constructed, and correctly described in outline. It is a two-hop
`itunesstored` → `bookassetd` chain that ends in the MobileGestalt cache, and the artifacts
confirm every field. It is also a configuration attack, not an activation bypass, and on this
build it cannot land a single byte: the transport refuses content writes to `/Downloads`,
`/Books`, and `/iTunes_Control/iTunes` alike while the device is `Unactivated`.

There is nothing to run here. The measured details are in `lab/session-2026-12-07.md`; the
layer-6 analysis is in [10-layer6-teardown.md](10-layer6-teardown.md).
