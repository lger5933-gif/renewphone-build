#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
test ! -e Vendor && test ! -L Vendor || { echo 'Use a clean source directory.'; exit 1; }
tmp=$(mktemp -d .bootstrap.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/Vendor"
get() {
 curl -q -fsSL --max-time 160 --proto '=https' --proto-redir '=https' "$1" -o "$tmp/$2"
 printf '%s  %s\n' "$3" "$tmp/$2" | shasum -a 256 -c -
}
get https://github.com/krzyzanowskim/OpenSSL/releases/download/4.1.1000/OpenSSL.xcframework.zip ssl.zip ddd170787481af63534baaef56ed26839eccbb022d1eb8580dd9d2847fc5fcec
get https://www.apple.com/appleca/AppleIncRootCertificate.cer Vendor/AppleRoot.cer b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024
get https://www.apple.com/certificateauthority/AppleRootCA-G3.cer Vendor/AppleRootG3.cer 63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179
get https://www.apple.com/certificateauthority/AppleWWDRCAG3.cer Vendor/wwdr.cer dcf21878c77f4198e4b4614f03d696d89c66c66008d4244e1b99161aac91601f
unzip -q "$tmp/ssl.zip" -d "$tmp/Vendor"
test -f "$tmp/Vendor/OpenSSL.xcframework/ios-arm64/OpenSSL.framework/Headers/cms.h"
mv "$tmp/Vendor" Vendor
echo 'Open RenewPhone.xcodeproj in Xcode.'
