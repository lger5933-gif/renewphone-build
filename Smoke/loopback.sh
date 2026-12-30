#!/bin/bash
set -euo pipefail
dir=$(mktemp -d)
cd "$dir"
git init -q
git fetch -q --depth=1 https://github.com/PlayLoader/PlayProxy.git d9ed1e40551d1aed6fcf96032707bd6e7b9735db
git checkout -q --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = d9ed1e40551d1aed6fcf96032707bd6e7b9735db
cat > Responder.swift <<'SWIFT'
import Foundation
@main struct Responder {
  static func main() async throws {
    try await PlayProxy.shared.startLoopback()
    await PlayProxy.shared.stopLoopback()
    try await PlayProxy.shared.startLoopback()
    try Data().write(to: URL(fileURLWithPath: "ready"))
    try await Task.sleep(nanoseconds: 60_000_000_000)
  }
}
SWIFT
swiftc -O -parse-as-library Sources/PlayProxy/*.swift Responder.swift -o smoke
python3 -m venv env
env/bin/python -m pip install --only-binary=:all: --disable-pip-version-check cryptography
./smoke &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
for i in {1..50}; do test ! -e ready || break; sleep 0.2; done
test -e ready
env/bin/python Tools/wg_client_test.py 127.0.0.1 51820 | tee checks.txt
grep -qx 'PASS handshake' checks.txt
grep -qx '0 failure(s)' checks.txt
