# RenewPhone (RenewDesk 2.7) — development build

Independent experimental iPhone client for the owner's Lgerkino development workflow. This repository contains source and isolated compilation checks only. No account credentials, device pairing records, development certificates, personal backups or signed production artifacts are included.

Current scope: read-only local device probe, fixed official release verification, and local key-possession challenge. **It does not implement on-device IPA signing, installation, or unattended renewal.** It has not been validated on an iPhone. Do not install this on a primary device or use it to replace an existing app. The CI artifact is unsigned and is for build verification, not a usable release.

## Build verification
Run the manually dispatched `Compile iOS development app` workflow. It uses a standard macOS hosted runner in this public repository, fetches hash-pinned public dependencies, and compiles without code signing. No Apple account credentials are required. The workflow has a 15-minute timeout and minimal repository permissions.

License: GPL-3.0; OpenSSL components retain their own license. See LICENSE and APACHE-2.0.txt.
