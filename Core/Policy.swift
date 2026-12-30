import CoreFoundation
import Foundation

#if SWIFT_PACKAGE
  import GuardC
#endif

enum Stop: Error {
  case transport, pairing, untrusted, identity, permission, inventory, expired, readback, source,
    consent, paused
}
typealias Row = [String: Any]
let baseID = "com.lgerkino.app"
let teamKey = "com.apple.developer.team-identifier"
let appKey = "application-identifier"

func check(_ ok: Bool, _ error: Stop) throws { if !ok { throw error } }
func strictTrue(_ v: Any?) -> Bool {
  guard let n = v as? NSNumber else { return false }
  return CFGetTypeID(n) == CFBooleanGetTypeID() && n.boolValue
}
func hash(_ d: Data) throws -> String {
  var output = [UInt8](repeating: 0, count: 32)
  try check(rd_hash(Array(d), d.count, &output) == 1, .untrusted)
  return output.map { String(format: "%02x", $0) }.joined()
}
func plist(_ data: Data) throws -> Row {
  guard let value = try PropertyListSerialization.propertyList(from: data, format: nil) as? Row
  else { throw Stop.untrusted }
  return value
}
func udid(_ s: String) throws -> String {
  try check(
    s.range(of: #"\A[0-9A-Fa-f]{8}-?[0-9A-Fa-f]{16}\z"#, options: .regularExpression) != nil,
    .identity)
  return s.uppercased().replacingOccurrences(of: "-", with: "")
}
enum Grant: Equatable {
  case text(Data)
  case flag(Bool)
  case list([Grant])
  case dict([String: Grant])
  init(_ v: Any, level: Int = 0) throws {
    try check(level < 10, .permission)
    if let s = v as? String {
      self = .text(Data(s.utf8))
    } else if let n = v as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() {
      self = .flag(n.boolValue)
    } else if let list = v as? [Any] {
      self = .list(try list.map { try Grant($0, level: level + 1) })
    } else if let dict = v as? Row,
      dict.keys.allSatisfy({ $0.utf8.allSatisfy { $0 > 32 && $0 < 127 } })
    {
      self = .dict(try dict.mapValues { try Grant($0, level: level + 1) })
    } else {
      throw Stop.permission
    }
  }
}
struct Identity: Equatable {
  let team: String, device: String, explicitTeam: Bool
  var bundle: String { baseID + "." + team }
  var app: String { team + "." + bundle }
  init(_ row: Row, device: String) throws {
    guard let e = row["Entitlements"] as? Row, let t = e[teamKey] as? String,
      t.range(of: #"\A[A-Z0-9]{10}\z"#, options: .regularExpression) != nil
    else { throw Stop.identity }
    self.team = t
    self.device = try udid(device)
    self.explicitTeam = row["TeamIdentifier"] != nil
    try check(
      (!explicitTeam || row["TeamIdentifier"] as? String == t)
        && row["CFBundleIdentifier"] as? String == bundle
        && row["CFBundleVersion"] as? String == "143"
        && row["CFBundleShortVersionString"] as? String == "2.7.143"
        && strictTrue(row["ProfileValidated"]), .identity)
    try check(
      try Grant(e) == Grant([teamKey: t, appKey: app, "get-task-allow": true] as Row), .permission)
  }
}
struct Profile: Equatable {
  let scope: Identity
  let id: UUID, issued: Date, end: Date, cert: Data, grants: Grant, digest: String
  init(_ row: Row, _ who: Identity, digest: String, now: Date) throws {
    guard let ent = row["Entitlements"] as? Row, ent[appKey] as? String == who.app,
      ent[teamKey] as? String == who.team,
      strictTrue(ent["get-task-allow"]), strictTrue(row["LocalProvision"]),
      row["ProvisionsAllDevices"] == nil,
      row["TeamIdentifier"] as? [String] == [who.team],
      row["ApplicationIdentifierPrefix"] as? [String] == [who.team],
      row["Platform"] as? [String] == ["iOS"], let devices = row["ProvisionedDevices"] as? [String],
      let certs = row["DeveloperCertificates"] as? [Data], certs.count == 1, !certs[0].isEmpty,
      let uuid = UUID(uuidString: row["UUID"] as? String ?? ""),
      let start = row["CreationDate"] as? Date,
      let finish = row["ExpirationDate"] as? Date, start <= now, start < finish,
      finish.timeIntervalSince(start) <= 7 * 86400 + 60
    else { throw Stop.inventory }
    try check(try devices.map(udid).filter { $0 == who.device }.count == 1, .inventory)
    scope = who
    id = uuid
    issued = start
    end = finish
    cert = certs[0]
    grants = try Grant(ent)
    self.digest = digest
  }
}
struct Inventory: Equatable {
  let who: Identity, records: [Profile]
  init(_ who: Identity, _ profiles: [Profile]) throws {
    try check(
      (1...128).contains(profiles.count) && Set(profiles.map(\.id)).count == profiles.count,
      .inventory)
    try check(profiles.allSatisfy { $0.scope == who }, .identity)
    self.who = who
    records = profiles.sorted { $0.id.uuidString < $1.id.uuidString }
  }
  var consistent: Bool {
    records.allSatisfy { $0.cert == records[0].cert && $0.grants == records[0].grants }
  }
  // Two identical but truncated inventories must not supersede the measured 143 baseline.
  var matchesBaseline: Bool { who.explicitTeam && consistent && records.count >= 14 }
  func candidate(_ new: Profile, now: Date) throws {
    try check(
      new.scope == who && matchesBaseline && records[0].grants == new.grants
        && records[0].cert == new.cert, .permission)
    try check(
      records.contains { $0.end > now } && new.end.timeIntervalSince(now) > 3600
        && new.issued <= now, .expired)
    try check(
      records.allSatisfy { $0.id != new.id && $0.issued < new.issued && $0.end < new.end },
      .inventory)
  }
  // No device API implemented here proves the adopted executable and profile.
  // An inventory, a callback or a build number can never unlock deployment.
  var installedExpiry: Date? { nil }
  func authorizeDeployment() throws { throw Stop.paused }
}
struct AppleTrust {
  let root: [UInt8], g3: [UInt8], wwdr: [UInt8]
  init(dir: URL) throws {
    func bytes(_ name: String) throws -> [UInt8] {
      Array(try Data(contentsOf: dir.appendingPathComponent(name + ".cer")))
    }
    root = try bytes("AppleRoot")
    g3 = try bytes("AppleRootG3")
    wwdr = try bytes("wwdr")
  }
  func verified(_ cms: Data) throws -> Row {
    try check((1...1_048_576).contains(cms.count), .untrusted)
    var out = [UInt8](repeating: 0, count: cms.count)
    let n = rd_profile(Array(cms), cms.count, root, root.count, g3, g3.count, &out, cms.count)
    try check(n > 0, .untrusted)
    return try plist(Data(out.prefix(Int(n))))
  }
  func developer(_ cert: Data, _ team: String) throws {
    try check(
      rd_developer(Array(cert), cert.count, root, root.count, wwdr, wwdr.count, team) == 1,
      .untrusted)
  }
  func collect(_ blobs: [Data], who: Identity, now: Date) throws -> Inventory {
    try check((1...512).contains(blobs.count), .inventory)
    var records = [Profile]()
    for b in blobs {
      let r = try verified(b)
      guard let e = r["Entitlements"] as? Row, let a = e[appKey] as? String else {
        throw Stop.inventory
      }
      if !a.contains(baseID) { continue }
      records.append(try Profile(r, who, digest: hash(b), now: now))
    }
    let inv = try Inventory(who, records)
    for cert in Set(inv.records.map(\.cert)) { try developer(cert, who.team) }
    return inv
  }
}
