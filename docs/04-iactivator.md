# 04 — iActivator

```
Path:      iActivator-main/iActivator-main
Language:  Python 3.12 / pywebview (Edge WebView2 on Windows, WebKit on macOS)
Size:      ~11.5k LOC, 44 Python files, 22 test files
Target:    iPhone 5s+, iOS 12–18 (README)
Status:    ACCOUNT / ACTIVATION — not an Activation Lock bypass
```

## 1. What it claims

"One-click iPhone activation & setup" over USB: activate through Apple's servers, set language
and region, skip the Setup Assistant (supervised mode, like Apple Configurator), install a Wi-Fi
profile, run a health check and produce a PDF report. The README is explicit:

> **Activation Lock (iCloud): Not bypassed.** An iPhone tied to someone else's Apple ID must be
> removed from the owner's account.

This is the honest tool in the collection. It solves a different problem: finishing activation
and setup on a device that is **not** Find My locked, or where the owner is present.

## 2. Architecture

| Module | Role |
|---|---|
| `iactivator/core.py` (1378 lines) | `Activator`, `AppleIDActivation`, activation, locale, cloud config, Wi-Fi, health checks |
| `iactivator/webui.py` | pywebview bridge; the browser UI calls Python methods |
| `iactivator/driver.py` | Windows Apple Mobile Device service / usbmux diagnostics |
| `iactivator/devicetext.py`, `labels.py`, `i18n.py` | Device text, UI labels, EN/UK/RU |
| `iactivator/history.py`, `settings.py`, `applog.py` | History DB, settings, logging |
| `iactivator/documents.py`, `report.py` | PDF report with `fpdf2` |
| `iactivator/notify.py`, `tray.py`, `single.py`, `autostart.py`, `update.py` | Desktop integration |
| `tests/` | 22 pytest modules covering activation, Apple login, driver, history, queue, … |

## 3. The activation flow

`Activator.run()` (`core.py:1072`):

```
connect()                                   create_using_usbmux(autopair=True)
read lockdown values                        ProductType / ProductVersion / ActivationState
if opts.activate:
    activate()                              core.py:1156
        MobileActivationService(...).state()
        if != Unactivated: done
        MobileActivationService(...).activate(skip_apple_id_query=True)
        (three attempts, reconnect between them)
set_language_region()
if opts.skip_setup:
    apply_cloud_configuration(keybag)       supervised skip, like Apple Configurator
if opts.wifi:
    wait for setup to finish
    install_wifi(profile)                   build_wifi_profile + read-back verification
```

The order is deliberate (`core.py:1080-1084`): activate over USB while the phone is offline, apply
the skip-setup configuration, and only then give it Wi-Fi. If Wi-Fi came first, Setup Assistant
would fetch its own empty configuration from Apple and overwrite the local one.

`activate()` uses pymobiledevice3's `MobileActivationService.activate(skip_apple_id_query=True)`.
That is Apple's own activation service over the USB lockdown tunnel; the computer supplies the
network. It works only when the device is eligible for activation — i.e. **not** Find My locked.

## 4. The owner sign-in path

`AppleIDActivation` (`core.py:718`) is for a locked device **when the owner is present**:

```
start()                                     core.py:733
  create_activation_session_info()
  POST drmHandshake
  create_activation_info_with_session()
  POST activation-info to Apple
  → buddyml form (Apple ID / password / 2FA)

submit(values)                              core.py:754
  send the owner's answers, keep server_info
  on success:
      activate_with_session(content, headers)
      set ActivationStateAcknowledged = True
```

This is not a bypass: it is the same Apple login form the Setup Assistant shows, driven through
the USB activation session. It needs the account password and whatever 2FA Apple asks for. The
password is cleared after the one request (`core.py:760-762`).

## 5. What is genuinely useful

- **Cloud configuration skip.** With a supervision keybag, it applies the same
  `SkipSetup`/`Buddy` configuration Apple Configurator uses. This is legitimate device
  provisioning, not lock removal.
- **Wi-Fi profile with read-back.** It builds a `.mobileconfig`, installs it, then reads the
  profile list back up to three times to confirm. This fixes the common 3uTools failure where the
  profile is silently rejected.
- **Health check.** Battery, Find My status, MDM enrollment, 30-day crash logs, SIM/carrier,
  replaced-parts baseline. Useful before buying or reselling a phone.
- **Driver diagnostics.** `driver.py` checks the Apple Mobile Device service, usbmux
  reachability, and USB device state on Windows — the same checks we ran manually.

## 6. Limitations

- README support stops at **iOS 18**. Your phone is 27.2.1; the UI may still connect, but the
  activation/setup steps are not validated on 27.
- Activation Lock is explicitly out of scope. On your device the activation service will return
  the lock state, not an activated device.
- The owner sign-in path needs the Apple ID password and 2FA; if you do not have them, it cannot
  help.
- The supervision keybag is stored in `%APPDATA%\iActivator` (Windows) or
  `~/Library/Application Support/iActivator` (macOS). Losing it means the phone must be erased
  before it can be supervised again.
- Settings export can include Wi-Fi passwords and the supervision key **unencrypted**.

## 7. Tests and our run

- 22 pytest modules; the suite covers activation, Apple login, driver, history, queue, presets,
  SIM, update, and more.
- In this environment `pytest` failed at collection because `fpdf` is not installed
  (`documents.py:12`). That is a missing optional dependency, not a code failure. Installing
  `fpdf2` would let collection proceed.

## 8. Code quality and security observations

- Clear separation: core logic, UI bridge, platform driver, documents, settings. Much better
  structured than ApplePie or R1nderPest.
- `UserFacingError` and `short_error` give readable failures; `device_state_hint` maps common
  lockdown errors to advice.
- Credentials are held only for the request that sends them; passwords are not persisted.
- The app auto-updates from GitHub and verifies size/checksum before replacing itself.
- The PDF/report and history store device identifiers; treat the data directory as sensitive.
- Still a desktop app with a broad surface (auto-start, tray, updater); review before running on
  a machine with other secrets.

## 9. Verdict for your iPhone 12

This is the tool to use **if the phone is yours and you have the Apple ID** — but in that case the
normal Setup Assistant or iCloud.com is simpler. On a Find My-locked device without the owner's
credentials, it cannot activate and does not claim to. It is not a bypass, and it will not remove
the masked owner account we saw in lockdown.
