import XCTest
import GuardC
#if canImport(Glibc)
import Glibc
#else
import Darwin
#endif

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
  func testPlatformContinuity() throws {
    func make(_ n: Int, _ platforms: [String]) throws -> Profile {
      var r = row147(n)
      r["Platform"] = platforms
      return try profile147(n, row: r)
    }
    let list = ["iOS", "xrOS", "visionOS"]
    let before = try Inventory(who147, [make(1, list)])
    XCTAssertNoThrow(try RenewalPlan(before: before, candidate: make(2, list), now: now))
    XCTAssertThrowsError(try RenewalPlan(before: before, candidate: make(2, ["iOS"]), now: now))
    for invalid in [["tvOS"], ["iOS", "macOS"], ["iOS", "iOS"], ["xrOS", "visionOS"]] {
      XCTAssertThrowsError(try make(2, invalid))
    }
  }
  func testLocalTunnelAddresses() {
    for address in ["10.7.0.10", "10.7.0.0", "10.7.0.2", "10.7.1.1"] {
      XCTAssertEqual(rd_supported_local(inet_addr(address)), 1)
    }
    for address in ["127.0.0.1", "10.7.0.1", "10.7.0.11", "192.168.1.1"] {
      XCTAssertEqual(rd_supported_local(inet_addr(address)), 0)
    }
  }
  func testWindowsPairingIdentifiers() {
    XCTAssertTrue(Pair.validIdentifier(UUID().uuidString))
    let id = "SAMPLE01-" + String(repeating: "a", count: 18)
    XCTAssertTrue(Pair.validIdentifier(id))
    XCTAssertTrue(Pair.validIdentifier(id + "1"))
    for bad in ["", "x", String(id.dropLast()), id + "12", id + "\n", id + "\0", id + ".", id + "/", id + "<"] {
      XCTAssertFalse(Pair.validIdentifier(bad))
    }
  }
  func testProbeStagesRejectMissingPairBeforeDial() throws {
    XCTAssertThrowsError(try Pair(Data()))
    let remoteOnly = try PropertyListSerialization.data(fromPropertyList: ["identifier":"lab"], format: .binary, options: 0)
    XCTAssertThrowsError(try Pair(remoteOnly))
    var row: Row = ["HostID": UUID().uuidString, "SystemBUID": UUID().uuidString,
      "DeviceCertificate":Data([1]), "HostCertificate":Data([2]), "HostPrivateKey":Data([3]),
      "identifier":"lab"]
    for format in [PropertyListSerialization.PropertyListFormat.xml, .binary] {
      let file = try PropertyListSerialization.data(fromPropertyList: row, format: format, options: 0)
      XCTAssertEqual(try Pair(file).host, row["HostID"] as? String)
    }
    row.removeValue(forKey: "DeviceCertificate")
    XCTAssertThrowsError(try Pair(PropertyListSerialization.data(fromPropertyList: row, format: .binary, options: 0)))
  }
  func testKeychainWildcardRequiresSamePriorScope() throws {
    func identity(_ group: String) throws -> Identity {
      var row = app147, ent = claims147
      ent["keychain-access-groups"] = [group]
      row["Entitlements"] = ent
      return try Identity(row, device: d)
    }
    let local = try identity(t + ".app")
    let old = try Profile(row147(1), local, digest: "one", now: now)
    let next = try Profile(row147(2), local, digest: "two", now: now)
    XCTAssertTrue(next.coversInstalled)
    let live = try Inventory(local, [old])
    XCTAssertNoThrow(try RenewalPlan(before: live, candidate: next, now: now))
    for group in ["ZZZZZ00000.app", t + ".", t + ".app*"] {
      XCTAssertFalse(try Profile(row147(2), identity(group), digest: "two", now: now).coversInstalled)
    }
    var row = row147(2), ent = claims147
    ent["keychain-access-groups"] = [t + ".app"]
    row["Entitlements"] = ent
    let changed = try Profile(row, local, digest: "three", now: now)
    XCTAssertThrowsError(try RenewalPlan(before: live, candidate: changed, now: now))
    ent["com.apple.security.application-groups"] = ["group.*"]
    row["Entitlements"] = ent
    XCTAssertFalse(try Profile(row, local, digest: "four", now: now).coversInstalled)
  }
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

  // 147 profile-only: one exact active record and all same developer cert.
  var claims147: Row {
    var c = claims
    c["com.apple.security.application-groups"] = ["group.com.lgerkino.app"]
    c["keychain-access-groups"] = [t + ".*"]
    return c
  }
  var app147: Row {
    var a = app
    a["TeamIdentifier"] = nil
    a["CFBundleVersion"] = "147"
    a["CFBundleShortVersionString"] = "2.7.147"
    a["Entitlements"] = claims147
    return a
  }
  var who147: Identity { try! Identity(app147, device: d) }
  func row147(_ n: Int, exact: Bool = true) -> Row {
    var r = record(n)
    if exact { r["Entitlements"] = claims147 }
    return r
  }
  func profile147(_ n: Int, row: Row? = nil) throws -> Profile {
    try Profile(row ?? row147(n), who147, digest: "synthetic-\(n)", now: now)
  }
  func inventory147() throws -> Inventory {
    var records = try (0..<14).map { try profile147($0, row: row147($0, exact: false)) }
    records.append(try profile147(14))
    return try Inventory(who147, records)
  }
  func plan147() throws -> RenewalPlan {
    try RenewalPlan(before: inventory147(), candidate: profile147(15), now: now)
  }
  func test147ExactIdentityAndLegacySeparation() throws {
    XCTAssertFalse(who147.explicitTeam)
    XCTAssertEqual(who147.build, "147")
    XCTAssertFalse(try inventory147().matchesBaseline)
    XCTAssertThrowsError(try inv().candidate(profile147(15), now: now))
    XCTAssertThrowsError(try RenewalPlan(before: inv(), candidate: p(record(15)), now: now))
    for key in ["com.apple.security.application-groups", "keychain-access-groups"] {
      var a = app147, c = claims147
      c[key] = nil
      a["Entitlements"] = c
      XCTAssertThrowsError(try Identity(a, device: d))
      c[key] = ["x", "y"]
      a["Entitlements"] = c
      XCTAssertThrowsError(try Identity(a, device: d))
    }
    var a = app147, c = claims147
    c["extra"] = true
    a["Entitlements"] = c
    XCTAssertThrowsError(try Identity(a, device: d))
    a = app147
    a["TeamIdentifier"] = "AAAAA00000"
    XCTAssertThrowsError(try Identity(a, device: d))
  }
  func test147RejectChangedGrantDeviceCertDuplicateOrOld() throws {
    let i = try inventory147()
    let good = try profile147(15)
    XCTAssertEqual(try RenewalPlan(before: i, candidate: good, now: now).candidate, good)
    for key in ["com.apple.security.application-groups", "keychain-access-groups"] {
      var r = row147(15), c = claims147
      c[key] = ["foreign"]
      r["Entitlements"] = c
      XCTAssertThrowsError(try RenewalPlan(before: i, candidate: profile147(15, row: r), now: now))
    }
    for (key, value) in [
      "DeveloperCertificates": [Data([4, 5, 6])],
      "ProvisionedDevices": [d, "12345678-0000000000000000"],
      "UUID": row147(14)["UUID"]!,
      "CreationDate": row147(14)["CreationDate"]!,
      "ExpirationDate": row147(14)["ExpirationDate"]!
    ] as Row {
      var row = row147(15)
      row[key] = value
      XCTAssertThrowsError(try RenewalPlan(before: i, candidate: profile147(15, row: row), now: now))
    }
    let historicalOnly = try Inventory(who147, Array(i.records.dropLast()))
    XCTAssertThrowsError(try RenewalPlan(before: historicalOnly, candidate: good, now: now))
    var r = row147(0, exact: false)
    r["DeveloperCertificates"] = [Data([9])]
    let oldDifferentCert = try Inventory(who147, [try profile147(0, row: r)] + Array(i.records.dropFirst()))
    XCTAssertThrowsError(try RenewalPlan(before: oldDifferentCert, candidate: good, now: now))
    XCTAssertThrowsError(try RenewalPlan(before: i, candidate: good, now: good.end.addingTimeInterval(-3500)))
  }
  func test147GateIsSingleUseAndNoWriteBeforeAuthOrAfterInvalidation() throws {
    let plan = try plan147()
    var sends = 0
    let after = try Inventory(who147, plan.before.records + [plan.candidate])
    let denied = InstallPermit(afterUserAuthentication: false)
    XCTAssertThrowsError(try ProfileAddition.execute(plan: plan, live: plan.before, now: now,
      permit: denied, send: { sends += 1 }, readback: { after }))
    XCTAssertEqual(sends, 0)
    let cancelled = InstallPermit(afterUserAuthentication: true)
    cancelled.invalidate()
    XCTAssertThrowsError(try ProfileAddition.execute(plan: plan, live: plan.before, now: now,
      permit: cancelled, send: { sends += 1 }, readback: { after }))
    XCTAssertEqual(sends, 0)
    let stale = try Inventory(who147, Array(plan.before.records.dropFirst()))
    let allowed = InstallPermit(afterUserAuthentication: true)
    XCTAssertThrowsError(try ProfileAddition.execute(plan: plan, live: stale, now: now,
      permit: allowed, send: { sends += 1 }, readback: { after }))
    XCTAssertEqual(sends, 0)
    XCTAssertFalse(allowed.hasBegun)
    try ProfileAddition.execute(plan: plan, live: plan.before, now: now,
      permit: allowed, send: { sends += 1 }, readback: { after })
    XCTAssertTrue(allowed.hasBegun)
    XCTAssertEqual(sends, 1)
    XCTAssertThrowsError(try ProfileAddition.execute(plan: plan, live: plan.before, now: now,
      permit: allowed, send: { sends += 1 }, readback: { after }))
    XCTAssertEqual(sends, 1)
  }
  func test147MissingOrChangedReadbackIsUncertainAndNoFallback() throws {
    let plan = try plan147()
    var sends = 0, reads = 0
    for after in [
      plan.before,
      try Inventory(who147, Array(plan.before.records.dropFirst()) + [plan.candidate]),
      try Inventory(who147, plan.before.records + [plan.candidate, profile147(16)])
    ] {
      let permit = InstallPermit(afterUserAuthentication: true)
      XCTAssertThrowsError(try ProfileAddition.execute(plan: plan, live: plan.before, now: now,
        permit: permit, send: { sends += 1 }, readback: { reads += 1; return after })) { error in
          guard let e = error as? Stop, case .mutationUnknown = e else { return XCTFail("must be uncertain") }
        }
      XCTAssertTrue(permit.hasBegun)
    }
    XCTAssertEqual(sends, 3); XCTAssertEqual(reads, 3)
    let permit = InstallPermit(afterUserAuthentication: true)
    XCTAssertThrowsError(try ProfileAddition.execute(plan: plan, live: plan.before, now: now,
      permit: permit, send: { sends += 1; throw Stop.transport }, readback: {
        reads += 1
        return plan.before
      })) { error in
        guard let e = error as? Stop, case .mutationUnknown = e else { return XCTFail("must be uncertain") }
      }
    XCTAssertEqual(sends, 4); XCTAssertEqual(reads, 3)
  }
}
