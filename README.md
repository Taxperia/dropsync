<p align="center">
  <img src=".github/assets/banner.svg" alt="DropSync — Your devices. Closer together." width="100%">
</p>

<p align="center">
  <strong>Private file sharing between your paired devices.</strong><br>
  Send files over your LAN or existing Tailscale network. No account required for personal sharing.
</p>

<p align="center">
  <a href="https://github.com/Taxperia/dropsync/actions/workflows/ci.yml"><img src="https://github.com/Taxperia/dropsync/actions/workflows/ci.yml/badge.svg" alt="Source checks"></a>
  <a href="https://github.com/Taxperia/dropsync/releases"><img src="https://img.shields.io/github/downloads/Taxperia/dropsync/total?color=268470" alt="GitHub release downloads"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-noncommercial-53675e" alt="DropSync Noncommercial License"></a>
  <img src="https://img.shields.io/badge/status-preview-d4a64a" alt="Preview software">
</p>

<p align="center">
  <a href="#screenshots">Screenshots</a> · <a href="#downloads">Downloads</a> · <a href="#get-started">Get started</a> · <a href="#run-from-source">Run from source</a> · <a href="SECURITY.md">Security</a> · <a href="CONTRIBUTING.md">Contribute</a>
</p>

> **Version status:** **0.8.0 preview** packages are available for Windows and Android. The Windows package passed its packaged smoke test; the Android app passed transfer, resume, pairing and notification checks on an emulator. Tests on a physical phone are still pending. There is no stable release yet; use synthetic files when evaluating this preview.

## Why DropSync?

- **A direct route.** Transfer between explicitly paired devices over a private network, without a DropSync cloud file relay.
- **Pair by scanning.** Scan a QR code with the Android app, or type the six-digit code. Both create the same encrypted trust between the devices.
- **You choose who receives.** Receiving asks for approval by default, and each device can have its own rule: accept automatically, always ask, or block.
- **Picks up where it stopped.** An interrupted transfer continues from the part that already arrived.
- **Whole folders, several devices.** Folders keep their structure, and one send can go to several devices at once.
- **Encrypted transfers.** Ed25519 identities, X25519 key agreement and AES-256-GCM file frames with authenticated completion receipts.
- **English and Turkish**, with light and dark themes.

## Screenshots

<p align="center">
  <img src=".github/assets/dashboard.png" alt="DropSync dashboard with three paired devices and two transfers in progress" width="100%">
  <br><sub>Dashboard: paired devices, running transfers and recent activity.</sub>
</p>

<table>
  <tr>
    <td width="50%"><img src=".github/assets/pairing.png" alt="Pairing window with a QR code and a six-digit code"><br><sub><b>Pairing.</b> Scan the QR code or type the one-time code.</sub></td>
    <td width="50%"><img src=".github/assets/devices.png" alt="Nearby devices, each with its own rule for incoming files"><br><sub><b>Devices.</b> Every device has its own rule for incoming files.</sub></td>
  </tr>
  <tr>
    <td><img src=".github/assets/send.png" alt="Send window in the dark theme with two devices selected and folder names kept"><br><sub><b>Sending.</b> Several devices at once, folders kept (dark theme).</sub></td>
    <td><img src=".github/assets/incoming-tr.png" alt="Turkish approval window for a folder with three files"><br><sub><b>Receiving.</b> One decision for a whole folder (Turkish interface).</sub></td>
  </tr>
</table>

<p align="center">
  <img src=".github/assets/android.png" alt="DropSync on Android: dashboard, paired devices, and an incoming folder with its notification" width="100%">
  <br><sub>Android: dashboard, paired devices, and Accept / Decline straight from the notification.</sub>
</p>

<sub>Screenshots of the 0.8.0 app with made-up device names, addresses, storage figures and files.</sub>

## Downloads

| Platform | Download | Status |
| --- | --- | --- |
| Windows x64 | [Windows installer (.exe)](https://github.com/Taxperia/dropsync/releases/download/v0.8.0-preview.1/DropSync-Setup-0.8.0.exe) | 0.8.0 preview; not code-signed, so Windows SmartScreen may warn |
| Android 8+ | [Android APK](https://github.com/Taxperia/dropsync/releases/download/v0.8.0-preview.1/DropSync-Android-0.8.0-preview.apk) | 0.8.0 preview; signed with the development certificate, installs over 0.7.0 |
| macOS / Linux | Build from source | Package targets exist; native validation is pending |

[Release notes and SHA-256 checksums](https://github.com/Taxperia/dropsync/releases/tag/v0.8.0-preview.1) list the checks and remaining limits of this preview. Update both devices: a new pairing needs 0.8.0 on both sides, while devices that are already paired keep working with 0.7.0. The older [0.7.0 preview](https://github.com/Taxperia/dropsync/releases/tag/v0.7.0-preview.1) and the [legacy 0.5.1 archive](https://github.com/Taxperia/dropsync/releases/tag/legacy-v0.5.1) remain available separately; 0.5.x cannot exchange files with newer versions.

EXE/APK files are distributed as release assets. They are not committed to the source repository. The Android APK uses the original development certificate; a production-signed release and store distribution are not available yet.

## Get started

1. Install the same version on both devices. On Windows, finish the one-time setup with a device name and receiving folder; later launches open the workspace directly. Use the same LAN or an existing Tailscale network.
2. Choose **Pair Device** on the computer and scan the QR code with DropSync on your phone. Without a camera, find the other device, compare its fingerprint through a trusted channel, and enter its six-digit code.
3. Choose files or a folder, select one or more paired devices, and send. The receiver accepts or declines the request, in the app or from the notification.
4. Find the result in **Shared** or the receiving folder. Opening a received file is always a separate user action.

Android's system Share menu can supply files or text to DropSync. Choose a receiving folder on Android before testing incoming files. Physical Android background, folder-access and bidirectional transfer acceptance remain pending.

On Windows you can also add **Send with DropSync** to the Explorer right-click and Send To menus, and start DropSync when you sign in. Both are off until you turn them on in **Settings**.

### What's new in 0.8.0

| Area | 0.8.0 preview |
| --- | --- |
| Pairing | QR code scanning on Android; a new pairing protocol that does not reveal the code to an impostor |
| Transfers | Resume after an interruption, folder structure, one approval per batch, sending to several devices |
| Control | Per-device rule for incoming files; a policy set by an organization still wins |
| Windows | Explorer right-click and Send To, start at sign-in, Accept / Decline buttons in notifications |
| Android | Accept / Decline in notifications, folder sending, camera scanner |
| Language | Complete Turkish interface next to English |
| Security | Fixes from an internal review of the desktop app, the local service and the account server; see [SECURITY.md](SECURITY.md) |

Already there since 0.7.0: background sharing from the tray or an Android foreground service, Send Text and Share Clipboard, speed limits, an OS-protected vault for identity and local records, opt-in VirusTotal lookup, and managed deployments (separate commercial permission required).

**Known limits.** The received part of an interrupted transfer is kept for up to 24 hours, but on Android it is lost if the system closes the app. Buttons in Windows notifications, physical Android devices, Android TV and macOS/Linux packages still need real-device testing. iOS is outside the current scope.

## Run from source

Use **Node.js 22.12+** and Git. Personal file sharing needs no account provider or external service configuration.

```bash
git clone https://github.com/Taxperia/dropsync.git
cd dropsync
npm ci
npm start
```

Open **http://127.0.0.1:47821/**. For the desktop interface, run `npm run desktop` instead of `npm start`. Review code and dependencies before running development software.

Windows uses the current user's DPAPI vault. macOS/Linux desktop uses the OS secret store; CLI mode requires a strong `DROPSYNC_VAULT_PASSPHRASE` of at least 12 characters, supplied through your local environment. Keep that value out of command history and source control. Quit older DropSync services before upgrading, and do not run two instances against the same data directory.

| Task | Command |
| --- | --- |
| Check JavaScript syntax | `npm run check` |
| Run isolated Node fixtures on a Docker-capable Linux host | `docker pull node:22-bookworm-slim`, then `bash scripts/test-isolated.sh` |
| Build Windows installer | `npm run dist:win` |
| Build macOS / Linux packages on their native OS | `npm run dist:mac` / `npm run dist:linux` |
| Build Android release | From `android/`: `./gradlew assembleRelease` with the existing release signing key configured |

See [CONTRIBUTING.md](CONTRIBUTING.md) for testing, signing requirements and release validation. Optional account-service settings are documented in `auth-server/.env.example`; sign-in never replaces device pairing.

## Privacy and limits

The current protocol encrypts file contents, names and hashes, but network addresses, device discovery names, public keys, transfer sizes and timing can remain visible. It does not claim full forward secrecy. Saved files and outgoing staging copies are ordinary filesystem files; local-record encryption does not encrypt your download folder.

The browser/API listens on loopback. Use private LAN/Tailscale peer connections; do not port-forward DropSync to the public internet. VirusTotal is off by default, and enabling hash lookup shares a content fingerprint with that provider. No antivirus result guarantees a file is safe.

The updater stays disabled until a publisher signing key is configured. Current source has not received a comprehensive independent security audit. Read the [security policy and threat model](SECURITY.md), and [report vulnerabilities privately](https://github.com/Taxperia/dropsync/security/advisories/new).

## Help shape the next release

Useful contributions include reproducible transfer bugs, accessibility feedback, Android OEM/SAF testing and native macOS/Linux validation. [Report a bug](https://github.com/Taxperia/dropsync/issues/new?template=bug_report.yml) or [suggest an improvement](https://github.com/Taxperia/dropsync/issues/new?template=feature_request.yml). Please keep private filenames, logs and credentials out of public reports.

If DropSync fits your workflow, a star helps others find it. Follow [Releases](https://github.com/Taxperia/dropsync/releases) for new packages.

## License

Copyright © 2026 **Miyotu**. [DropSync Noncommercial License 1.0](LICENSE) permits noncommercial use, modification and redistribution under its terms. Commercial/business use requires separate written permission. This is source-available software under a noncommercial license, not an OSI-approved open-source license. Third-party licenses and earlier valid grants remain intact.
