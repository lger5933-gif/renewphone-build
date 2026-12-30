import XCTest

@testable import PhoneCore

final class PhoneTests: XCTestCase {
  let t = "ABCDE12345", d = "12345678-1234567890abcdef",
    now = Date(timeIntervalSince1970: 2_000_000_000)
  var claims: Row { [teamKey: t, appKey: t + "." + baseID + "." + t, "get-task-allow": true] }
  var app: Row {
    [
      "TeamIdentifier": t, "CFBundleIdentifier": baseID + "." + t, "CFBundleVersion": "143",
      "CFBundleShortVersionString": "2.7.143", "ProfileValidated": true, "Entitlements": claims,
    ]
  }
  var who: Identity { try! Identity(app, device: d) }
  func record(_ i: Int) -> Row {
    var g = claims
    g["keychain-access-groups"] = [t + ".*"]
    g["com.apple.security.application-groups"] = ["group.test"]
    return [
      "TeamIdentifier": [t], "ApplicationIdentifierPrefix": [t], "Entitlements": g,
      "LocalProvision": true,
      "Platform": ["iOS"], "ProvisionedDevices": [d],
      "UUID": String(format: "12345678-90AB-CDEF-0123-%012d", i),
      "CreationDate": now.addingTimeInterval(Double(i) - 100000),
      "ExpirationDate": now.addingTimeInterval(50000 + Double(i)),
      "DeveloperCertificates": [Data([1, 2, 3])],
    ]
  }
  func p(_ row: Row) throws -> Profile { try Profile(row, who, digest: "lab", now: now) }
  func history(_ n: Int = 14) throws -> [Profile] { try (0..<n).map { try p(record($0)) } }
  func inv() throws -> Inventory { try Inventory(who, history()) }
  func testInventory() throws {
    let inventory = try inv()
    XCTAssertEqual(inventory.records.count, 14)
    XCTAssertTrue(inventory.consistent)
    XCTAssertNil(inventory.installedExpiry)
    XCTAssertThrowsError(try inventory.authorizeDeployment())
    try inventory.candidate(p(record(15)), now: now)
  }
  func testMissingTeamBlocksSignature() throws {
    var row = app
    row["TeamIdentifier"] = nil
    let missing = try Identity(row, device: d)
    let a = try Inventory(
      missing, (0..<14).map { try Profile(record($0), missing, digest: "lab", now: now) })
    XCTAssertThrowsError(try a.candidate(p(record(15)), now: now))
  }
  func testPartialAndForeign() throws {
    let partial = try Inventory(who, history(13))
    XCTAssertThrowsError(try partial.candidate(p(record(15)), now: now))
    let other = try Identity(app, device: "12345678-0000000000000000")
    XCTAssertThrowsError(try Inventory(other, history()))
    var row = record(15)
    row["ProvisionedDevices"] = [other.device]
    let foreign = try Profile(row, other, digest: "lab", now: now)
    XCTAssertThrowsError(try inv().candidate(foreign, now: now))
  }
  func testWrongClaimTypes() throws {
    for key in [
      teamKey, appKey, "get-task-allow", "keychain-access-groups",
      "com.apple.security.application-groups",
    ] {
      var c = claims
      c[key] = 1
      var a = app
      a["Entitlements"] = c
      XCTAssertThrowsError(try Identity(a, device: d))
    }
  }
  func testIdentity() throws {
    for (k, v) in [
      "TeamIdentifier": "AAAAA12345", "ProfileValidated": 1, "CFBundleVersion": "147",
      "CFBundleIdentifier": baseID, "CFBundleShortVersionString": "2.7.147",
    ] as Row {
      var a = app
      a[k] = v
      XCTAssertThrowsError(try Identity(a, device: d))
    }
    XCTAssertThrowsError(try Identity(app, device: "bad"))
  }
  func testDifferentOldGrants() throws {
    var r = record(13)
    var g = r["Entitlements"] as! Row
    g["com.apple.security.application-groups"] = ["other"]
    r["Entitlements"] = g
    let a = try Inventory(who, history(13) + [p(r)])
    XCTAssertFalse(a.consistent)
    XCTAssertThrowsError(try a.candidate(p(record(15)), now: now))
  }
  func testCandidateMismatch() throws {
    let i = try inv()
    for (k, v) in [
      "UUID": record(5)["UUID"]!, "DeveloperCertificates": [Data([0])], "Entitlements": claims,
      "CreationDate": now.addingTimeInterval(-120000),
      "ExpirationDate": now.addingTimeInterval(49000),
    ] as Row {
      var r = record(15)
      r[k] = v
      XCTAssertThrowsError(try i.candidate(p(r), now: now))
    }
  }
  func testDeviceScope() throws {
    for (k, v) in [
      "LocalProvision": 1, "ProvisionedDevices": [d, d], "ProvisionsAllDevices": true,
      "TeamIdentifier": ["BAD"],
      "DeveloperCertificates": [Data([0]), Data([1])], "Platform": ["tvOS"],
      "ExpirationDate": now.addingTimeInterval(600000),
    ] as Row {
      var r = record(15)
      r[k] = v
      XCTAssertThrowsError(try p(r))
    }
  }
  func testDuplicatesAndEmpty() throws {
    XCTAssertThrowsError(try Inventory(who, []))
    XCTAssertThrowsError(try Inventory(who, history() + history(1)))
  }
  func testExpiry() throws {
    let i = try inv()
    XCTAssertThrowsError(try i.candidate(p(record(15)), now: now.addingTimeInterval(50014)))
  }
  func testRedirects() throws {
    for u in [
      "http://github.com/", "https://gh-proxy.com/",
      "https://release-assets.githubusercontent.com.example.org/github-production-release-asset/a",
      "https://user@release-assets.githubusercontent.com/github-production-release-asset/a",
      "https://release-assets.githubusercontent.com:444/github-production-release-asset/a",
    ] {
      XCTAssertFalse(Release.allows(URL(string: u)!, asset: true))
    }
    XCTAssertTrue(Release.allows(Release.ipa, asset: true))
    XCTAssertTrue(Release.allows(Release.index, asset: false))
  }
  func testNoConsent() async {
    do {
      _ = try await Release.fetch(confirmed: false)
      XCTFail()
    } catch Stop.consent {} catch { XCTFail() }
  }
  func testCorruption() {
    XCTAssertThrowsError(try Release.manifest(Data("{}".utf8)))
    XCTAssertThrowsError(try Release.validate(Data()))
  }
  func testPublishedArtifacts() throws {
    guard let root = ProcessInfo.processInfo.environment["RD_FIXTURES"] else {
      throw XCTSkip("set RD_FIXTURES for public release and CA tests")
    }
    let dir = URL(fileURLWithPath: root)
    func get(_ f: String) throws -> Data { try Data(contentsOf: dir.appendingPathComponent(f)) }
    try Release.manifest(get("list143.json"))
    var d = try get("b147.ipa")
    try Release.validate(d)
    d[4096] ^= 1
    XCTAssertThrowsError(try Release.validate(d))
    XCTAssertThrowsError(try Release.validate(get("b143.ipa")))
    let trust = try AppleTrust(dir: dir)
    XCTAssertThrowsError(try trust.verified(get("AppleRoot.cer")))
    XCTAssertThrowsError(try trust.developer(get("wwdr.cer"), t))
    XCTAssertThrowsError(try Probe.read(pairing: Data(), trust: trust))
  }
  func testLivePublicDownload() async throws {
    guard ProcessInfo.processInfo.environment["RD_PUBLIC"] == "1" else {
      throw XCTSkip("explicit public download opt-in")
    }
    let bytes = try await Release.fetch(confirmed: true)
    XCTAssertEqual(bytes.count, Release.length)
  }
}
