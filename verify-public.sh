#!/bin/bash
# Opt-in public assets for integration tests. No pairing or private files.
set -euo pipefail
cd "$(dirname "$0")"
test -d Vendor || bash prepare.sh
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp Vendor/{AppleRoot,AppleRootG3,wwdr}.cer "$tmp"
get(){
 curl -q -fsSL --max-time 160 --proto '=https' --proto-redir '=https' "$1" -o "$tmp/$2"
 printf '%s  %s\n' "$3" "$tmp/$2" | shasum -a 256 -c -
}
get https://raw.githubusercontent.com/lger5933-gif/lgerkino-releases/b6cc6253cc722e1c880705c3c38caeab3477c1e5/apps.json list143.json 14745c5faa7298da6e4b87bc13ddfd0378a33eb895d796906a912a4cd2b41397
get https://github.com/lger5933-gif/lgerkino-releases/releases/download/v2.7.143-b143/Lgerkino-v2.7.143-b143.ipa b143.ipa 2fde41ddfb55ff17fd6f2cc9fe01929ba99a4b83d0d70548070bc64522d1d773
get https://github.com/lger5933-gif/lgerkino-releases/releases/download/v2.7.147-b147/Lgerkino-v2.7.147-b147.ipa b147.ipa 817381a3245705d18dcf3131991548dca01b4a94bdbffe3558956efe6a824f68
RD_FIXTURES="$tmp" RD_PUBLIC=1 swift test -j 3
echo 'Public release and trust fixtures checked.'
