# 06 — appleservices

```
Path:      appleservices-family-private-master/appleservices-family-private-master
Language:  Go 1.26
Size:      root package + gsa + anisette + aps + icloud + internal + 3 commands
Target:    Apple ID / iCloud account services (not a device tool)
Status:    ACCOUNT — legitimate authentication stack; requires the owner's credentials
```

## 1. What it claims

The README (Chinese) describes a non-commercial, source-available client for:

- device identity authentication (anisette / ADI),
- Apple ID login (GSA/SRP),
- two-factor authentication (trusted-device code or SMS),
- iCloud login token (`mmeAuthToken`) retrieval,
- optional Windows verification-code entry: register a device, query its status, and
  listen for AuthKit login requests.

It is explicit that `cmd/login` does **not** register the device with Apple or receive
Apple verification pushes by default. A successful login means Apple accepted the
authentication and returned an iCloud token; it does not mean the program appears in the
account's device list or can receive future 2FA pushes. `state/device.json` holds a
stable authentication identity. The Windows scripts (`run-login.ps1`, `run-multi.ps1`,
`run-trusted-device.ps1`) wrap the binaries.

## 2. What it actually is

A Go implementation of Apple's account-side protocols. It is not an activation-lock tool
and it never talks to `mobileactivationd`. It is the stack you would use if you had the
**owner's Apple ID password and 2FA** and wanted to obtain iCloud tokens, read storage
quotas, manage Hide My Email, or emulate a trusted device.

## 3. Package map

| Package / path | Role |
|---|---|
| `flow.go` | `Login` orchestrator: backend interface, pending 2FA, session snapshot, delegate fetch |
| `storage.go`, `appleservices.go` | State and top-level API |
| `gsa/` | Grand Slam Authentication: `client.go` (SRP init/complete, anisette headers), `session.go`, `twofactor.go`, `anisette.go`, `app_token.go`, `circle.go`, `verified_session.go`, `transport.go`, `apple_root_ca.go` + pinned G3 root |
| `anisette/` | ADI provisioning (`provision.go`), Albert calls (`albert.go`), provider state (`state.go`), server list, transport |
| `aps/` | Apple Push Service client (`client.go`), IDMS (`idms.go`), native push (`native.go`, `native_push.cs`), proxy, wire format |
| `icloud/` | Delegate tokens (`delegate.go`), HME (`hme.go`), PET (`pet.go`), plan (`plan.go`), purchase (`purchase*.go`), SAP (`sap.go`), storage (`storage.go`), probe |
| `internal/` | SRP (`srp/`), control, account setup, circle, dashboard, delegate probe, HTTP helpers, UUID, SAP, background exec |
| `cmd/login/` | Interactive login, state directory, file store |
| `cmd/trusted-device/` | Trusted-device emulation: circle, push, HME, maintenance, panel, store-code handoff |
| `cmd/dashboard/` | Local dashboard |
| `nativeadi/` | Native ADI helper (macOS-oriented) |

## 4. Login flow

`flow.go` defines a `loginBackend` (`:14`) with `Login`, `RequestTrustedDeviceCode`,
`SubmitTrustedDeviceCode`, `RequestSMSCode`, `SubmitSMSCode`, `Snapshot`. `Login`
(`:33`) drives the backend through password authentication, any pending 2FA, and then a
delegate/token fetch. The concrete backend is `gsa.Client` (`gsa/client.go`), which
implements SRP and the anisette headers.

`cmd/login` is the interactive path: it prompts for the Apple ID and password (password
input is not echoed), stores a stable device identity under the state directory, and
writes the resulting session. `cmd/trusted-device` goes further: it registers a
Mac-like device and listens for AuthKit login notifications, and the docs record actual
tests where a locally generated six-digit code completed a real 2FA challenge.

## 5. The `docs/` folder is a field log, not a bypass guide

`docs/handoff-icloud-activation.md` is the most useful file in the repo for understanding
what this stack can and cannot do. It documents, with dates and raw error codes:

- GSA login, SRP proof, and 2FA (trusted-device and SMS) on multiple accounts.
- Anisette/ADI provisioning failures (`-29004`, `-22406`).
- HTTP 423 / `-22981` SMS rate limits and `noTrustedDevices`.
- iCloud delegate/token results: HTTP 401, HTTP 409 `ICLOUD_UNSUPPORTED_DEVICE` / 3001.
- Terms acceptance, NAC/v2 delegate, and quota reads (5 GiB free, 0 used).
- Purchase attempts ending at store authentication (429, 503, 404, 204).

The document is careful about evidence: local tests are not Apple acceptance, and a
token/quota read is not a purchase. That is the right standard.

The other docs (`trusted-device.md`, `official-icloud-verification.md`,
`protocol-audit.md`, `icloud-setup-terms-plan.md`) cover the trusted-device path,
official iCloud verification, protocol audit, and the terms-update plan.

## 6. Relevance to the iPhone 12

- **With the owner's credentials:** this stack can obtain the account token that the
  activation flow needs, and `cmd/trusted-device` can receive/complete 2FA on the PC.
  That is the legitimate "owner signs in" route — the same thing iActivator drives
  through the Setup Assistant. It is not a lock bypass.
- **Without the credentials:** nothing here helps. The phone is locked to a masked owner
  account (`fm-activation-locked=YES`); this code cannot enumerate or remove that.
- **Server-side removal:** even a valid `mmeAuthToken` does not remove Find My /
  Activation Lock on Apple's servers. Only the account holder removing the device, or
  Apple Support with proof of purchase, does that.

## 7. Build and tests

- Requires Go 1.26 or newer. This PC has no `go` installed, so the suite was not run.
- The repo has extensive `_test.go` files across `gsa`, `icloud`, `aps`, `cmd/login`,
  `cmd/trusted-device`, and `internal`.
- The Windows scripts expect prebuilt binaries under `bin/`; the README says `bin/login.exe`
  may already be present.
- License: PolyForm Noncommercial 1.0.0. The repo also carries a disclaimer and takedown
  policy.

## 8. Security observations

- Handles passwords, 2FA codes, DSIDs, PETs, and tokens. State directories are sensitive;
  never commit or share them.
- Anisette provisioning is a device-identity mechanism; using another account's identity
  is both an account-security risk and an Apple policy violation.
- The trusted-device emulation is powerful: it can receive AuthKit login requests and
  submit codes. Treat it as account-takeover tooling if pointed at an account you do not
  own.
- The code is careful about not printing secrets in some paths, but the docs contain
  account-specific details. Do not publish the state or logs.

## 9. Verdict for your iPhone 12

Account-side only. It is the right tool if you own the Apple ID and want to authenticate
from Windows; it is not a device unlock and cannot remove the Activation Lock. Without the
owner's password and 2FA, it has no path to this phone.
