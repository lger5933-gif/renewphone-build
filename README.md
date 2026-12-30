# RenewPhone 2.9 - development build

Independent experimental iPhone client for the owner's Lgerkino development workflow. This repository contains source and isolated compilation checks only. No account credentials, device pairing records, development certificates, personal backups or signed production artifacts are included.

Current scope: an explicit, foreground profile-only addition for observed Lgerkino 2.7.147, using a user-selected Apple-signed newer profile and local pairing file. It previews the exact current identity, grants, devices, certificate consensus and profile inventory; after separate biometric authentication it rechecks everything over the pinned local TLS connection and may only add one profile with com.apple.misagent. No removals, certificate changes, IPA signing, application installation, network authentication or unattended renewal. Exact readback confirms the new profile is present and old profiles remain, not that iOS uses it or that the app launches after old expiry. Uncertain attempted writes latch and cannot be retried by this UI. Native connection and actual iOS addition are not yet verified: stop on any discrepancy. The CI artifact is unsigned and is for build verification, not a usable release. Do not replace Lgerkino or other production apps with it.

## Build verification
Run the manually dispatched `Compile iOS development app` workflow. It uses a standard macOS hosted runner in this public repository, fetches hash-pinned public dependencies, and compiles without code signing. No Apple account credentials are required. The workflow has a 15-minute timeout and minimal repository permissions.

License: GPL-3.0; OpenSSL components retain their own license. See LICENSE and APACHE-2.0.txt.
