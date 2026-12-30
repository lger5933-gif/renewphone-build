# RenewPhone 2.9.2

Continuation of the 2.9 iPhone client. Developer test build for an existing Lgerkino 2.7.147 installation. No Apple credentials, signing keys, device records or backups in this repository. The CI output is an unsigned application and cannot be installed directly.

## On the phone

Connect to Wi-Fi. In WireGuard enable the [standard local-only configuration](https://github.com/SideStore/SideStore/releases/download/0.3.1/SideStore.conf). Stop any other local responder first. Its keys are public, so the app requires an independently pinned paired TLS session. The listener is local to this device and stops when the app backgrounds. The existing local tunnel mode is still available.

1. Test the route without a pairing file. This only checks a local TCP port.
2. Select your existing local Lockdown pairing plist for a separate read-only check. Remote-only records are unsupported. Do not send private materials or save them to cloud storage.
3. Use the existing authenticated SideInstaller developer portal to save a profile for the exact installed App ID on this phone. Decline any certificate changes. Return to RenewPhone, authorize the local check, select the new file, then reselect the pairing record for preview.
4. Only after checking the dates and identity, authorize one profile addition with biometrics. The app rechecks device, identity, grants, certificate, device list, issue and expiry dates and full target profile inventory. An uncertain result locks further writes. No automatic retry. A successful readback does not establish which profile iOS uses. Confirm launch and data after the prior latest expiry.

No certificate management, IPA signing, app installation, removal or app updates. On systems which omit EnableServiceSSL for installation_proxy, only the fixed local Lookup query is permitted on that service. Its results are metadata, never sufficient for a write. Lockdown and misagent always require paired TLS. The platform list must exactly match the prior compatible profile (iOS only or the observed Apple iOS/xrOS/visionOS set).

The original pinned release download and local IPA verification remain checks only. Renewal on a physical phone is unverified.

## Verification and licensing

The manual workflow runs Swift tests, synthetic TLS and CMS transactions in isolated sockets, the pinned upstream WireGuard test against localhost, public download validation and an unsigned Xcode build. No real device or account access in CI.

RenewPhone sources retain GPL-3.0. OpenSSL is under Apache-2.0. The combined app includes [PlayProxy](https://github.com/PlayLoader/PlayProxy/tree/d9ed1e40551d1aed6fcf96032707bd6e7b9735db) under AGPL-3.0, see its [license](https://github.com/PlayLoader/PlayProxy/blob/d9ed1e40551d1aed6fcf96032707bd6e7b9735db/LICENSE) and corresponding source. Retain all license and source obligations when distributing.
