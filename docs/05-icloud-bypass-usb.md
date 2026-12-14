# 05 — iCloud-bypass-via-USB

```
Path:      iCloud-bypass-via-USB-master/iCloud-bypass-via-USB-master
Language:  Python 3
Size:      bypass.py 150 lines, usbmux.py 270 lines
Target:    checkra1n-jailbroken A5–A11, iOS 12/13 era
Status:    DEAD on A14 / 27.2.1 — checkra1n cannot jailbreak this SoC
```

## 1. What it claims

A small "iCloud Bypass" script. The README (`README.MD`) says to install
`libimobiledevice` and `paramiko`, jailbreak the iPhone with **checkra1n**, then run
`python3 bypass.py`. There is no support table, no version check, and no explanation of
what the script actually changes.

## 2. What it actually is

Two files with no exploit code:

| File | Role |
|---|---|
| `usbmux.py` | A pure-Python implementation of the usbmux protocol (binary v0 and plist v1), including device discovery and TCP connect to a device port over USB |
| `bypass.py` | A local TCP relay (localhost:2222 → device port 44) plus an SSH client that runs one shell command |

The script does not attack Activation Lock. It assumes the device is already jailbroken,
that checkra1n's SSH server is reachable on **port 44 over usbmux**, and that the default
root password is still `alpine`.

## 3. `usbmux.py` — the reusable part

The file is a compact reference for the protocol:

- `SafeStreamSocket` (`:22`) — exact-length send/receive.
- `BinaryProtocol` (`:59`) — the old binary framing: 16-byte header
  `(length, version, type, tag)`; `TYPE_CONNECT` packs `DeviceID + big-endian PortNumber`
  (`:72-78`).
- `PlistProtocol` (`:117`) — the v1 framing used by modern usbmuxd; payload is a plist
  with `MessageType`, `ProgName`, `ClientVersionString`.
- `MuxConnection` (`:156`) — on Windows connects to `127.0.0.1:27015`; elsewhere to
  `/var/run/usbmuxd` (`:160-166`).
- `USBMux.connect` (`:256`) — opens a fresh connection, sends `Connect` with the port,
  and returns the raw socket. The port is byte-swapped because usbmux carries it in
  network order (`:220-226`).

This is genuinely useful: it is the same protocol pymobiledevice3 and libimobiledevice
speak, written in ~270 readable lines.

## 4. `bypass.py` — what the command does

`PhoneConnect` (`:89`) defaults to **device port 44 → local port 2222**. Port 44 is the
SSH/dropbear port that checkra1n exposes over usbmux. `TCPRelay` (`:53`) accepts a local
connection, calls `mux.connect(dev, 44)`, and pumps bytes both ways with `SocketRelay`
(`:15`), a `select`-based loop with a 64 KB buffer.

The main block (`:123-150`) then:

```python
client.connect(hostname="localhost", username="root", password="alpine", port=2222)
client.exec_command(
    "cd /; mount -o rw,union,update /;"
    "cd /Applications; mv Setup.app Setup.app.bak;"
    "uicache -a; killall -9 SpringBoard"
)
```

Effect: remount the root filesystem read-write, rename `/Applications/Setup.app` to
`Setup.app.bak`, rebuild the icon cache, and restart SpringBoard. The device skips the
Setup Assistant and lands on the home screen.

That is a **setup-screen skip**, not an Activation Lock removal. The activation record
and the Find My lock are enforced by `mobileactivationd` and the SEP/baseband state, not
by the presence of `Setup.app`. On a device that is already activated but showing the
setup screen, renaming Setup.app can look like a bypass. On a device stuck at the
Activation Lock screen, it does not create an activation record.

## 5. Why it cannot work on the iPhone 12

1. **checkra1n is a checkm8 exploit.** checkm8 exists in BootROM on A5–A11 only.
   The iPhone 12 is A14 (`t8101`, ChipID 33025). There is no checkra1n jailbreak for it,
   so there is no SSH server on port 44.
2. Without SSH, `bypass.py` cannot run its command. The relay starts, but the paramiko
   connection fails.
3. Even on an A11 device, the script does not touch the activation record, the baseband
   ticket, or the Find My state. It only removes the setup application.

There are no device/version checks in the code, so it will happily try on any device and
fail at the SSH step.

## 6. Security observations

- **Hard-coded root password** `alpine` (`:131-132`). This is the checkra1n default; if
  the user changed it, the script fails.
- **No host-key verification**: `AutoAddPolicy()` (`:138`) accepts any key. On a
  localhost relay the risk is small, but it is still the wrong default.
- **No integrity checks** on anything; the command is a fixed string.
- **No cleanup**: `Setup.app.bak` stays renamed; there is no restore path.
- The relay binds `localhost` only (`:105`), which is correct.

## 7. What is worth reusing

- `usbmux.py` as a teaching implementation of the protocol, especially the v0/v1
  negotiation and the port byte order.
- The `select`-based relay pattern for forwarding a device service to a local port.
- Nothing else: the bypass logic is a one-line setup-skip tied to a jailbreak that does
  not exist on this hardware.

## 8. Verdict for your iPhone 12

Dead. checkra1n cannot target A14, so the SSH precondition is impossible, and the
command itself would not remove Activation Lock even if SSH were available. This tool is
only relevant to A5–A11 devices from the iOS 12/13 era.
