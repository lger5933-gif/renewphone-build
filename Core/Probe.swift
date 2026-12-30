import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

enum SessionIssue: Error {
  case timeout, disconnected, rejectedHost, locked, refused, noReply
}

#if SWIFT_PACKAGE
  import GuardC
#endif

struct Pair {
  let host: String, buid: String, deviceCert: [UInt8], hostCert: [UInt8], key: [UInt8]
  // Some Windows pairing records contain an opaque ASCII identifier
  // instead of a UUID. The peer must still match the pinned certificate.
  static func validIdentifier(_ s: String) -> Bool {
    guard (1...64).contains(s.utf8.count) else { return false }
    return UUID(uuidString: s) != nil ||
      s.range(of: #"\A[A-Za-z0-9]{8}-[A-Za-z0-9]{18,19}\z"#, options: .regularExpression) != nil
  }
  init(_ bytes: Data) throws {
    try check((1...262144).contains(bytes.count), .pairing)
    guard let d = try? plist(bytes) else { throw Stop.pairing }
    guard let h = d["HostID"] as? String, Self.validIdentifier(h),
      let b = d["SystemBUID"] as? String, Self.validIdentifier(b),
      let a = d["DeviceCertificate"] as? Data, let c = d["HostCertificate"] as? Data,
      let k = d["HostPrivateKey"] as? Data,
      [a, c, k].allSatisfy({ (1...32768).contains($0.count) })
    else { throw Stop.pairing }
    host = h
    buid = b
    deviceCert = Array(a)
    hostCert = Array(c)
    key = Array(k)
  }
}
private final class Link {
  let handle: OpaquePointer
  private(set) var lookupOnly = false
  init(_ port: UInt16) throws {
    guard let h = rd_open(port) else { throw Stop.transport }
    handle = h
  }
  deinit { rd_close(handle) }
  func restrictToLookup() { lookupOnly = true }
  func secure(_ p: Pair) throws {
    try check(
      rd_tls(
        handle, p.deviceCert, p.deviceCert.count, p.hostCert, p.hostCert.count, p.key, p.key.count)
        == 1, .pairing)
  }
  fileprivate func addProvisioningProfile(_ cms: Data) throws {
    // The native API emits one bounded fixed Install request over the already
    // authenticated misagent TLS service. No generic mutation path.
    var buf = [UInt8](repeating: 0, count: 65536)
    let n = rd_install_profile(handle, Array(cms), cms.count, &buf, 65536)
    try check(n > 0, .transport)
    let response = try plist(Data(buf.prefix(Int(n))))
    try check(response["Error"] == nil && response["Status"] as? Int == 0, .transport)
  }
  func ask(_ r: Row, cap: Int = 1_048_576) throws -> Row {
    if lookupOnly {
      guard r["Command"] as? String == "Lookup", r.count == 2,
            let options = r["ClientOptions"] as? Row, options["ApplicationType"] as? String == "User",
            Set(options.keys).isSubset(of: ["ApplicationType", "BundleIDs", "ReturnAttributes"])
      else { throw Stop.permission }
    }
    let d = try PropertyListSerialization.data(fromPropertyList: r, format: .xml, options: 0)
    var buf = [UInt8](repeating: 0, count: cap)
    let n = rd_exchange(handle, Array(d), d.count, &buf, cap)
    let opening = r["Request"] as? String == "StartSession"
    if opening && n <= 0 {
      switch errno {
      case EAGAIN, ETIMEDOUT: throw SessionIssue.timeout
      case ECONNRESET, EPIPE: throw SessionIssue.disconnected
      default: throw SessionIssue.noReply
      }
    }
    try check(n > 0, .transport)
    let response = try plist(Data(buf.prefix(Int(n))))
    if opening && response["Error"] != nil {
      // Only expose fixed categories. Never display raw device replies.
      switch response["Error"] as? String {
      case "InvalidHostID", "InvalidPairRecord", "MissingPairRecord": throw SessionIssue.rejectedHost
      case "PasswordProtected", "DeviceLocked": throw SessionIssue.locked
      default: throw SessionIssue.refused
      }
    }
    try check(response["Error"] == nil, .transport)
    return response
  }
}
enum ProbeStage: String {
  case file = "解析本机配对文件"
  case route = "连接本机设备服务"
  case session = "建立配对会话"
  case tls = "核对配对 TLS 证书"
  case device = "核对设备与系统"
  case apps = "连接应用查询服务"
  case identity = "核对 Lgerkino 身份与权限"
  case profiles = "连接描述文件服务"
  case inventory = "两次读取并验证 Apple 描述文件"
  case verified = "设备和清单已核验"
}
struct Live {
  let inventory: Inventory
  fileprivate init(_ i: Inventory) { inventory = i }
}
enum Probe {
  // No pairing IDs, credentials or commands are sent for this check.
  static func testRoute() throws {
    try check(rd_interface() != 0, .noInterface)
    let link = try Link(62078)
    withExtendedLifetime(link) {}
  }
  static func read(pairing: Data, trust: AppleTrust, stage: (ProbeStage) -> Void = { _ in }) throws -> Live {
    try connection(pairing: pairing, trust: trust, stage: stage) { first, _, _ in Live(first) }
  }
  static func prepareRenewal(pairing: Data, cms: Data, trust: AppleTrust) throws -> RenewalPlan {
    try connection(pairing: pairing, trust: trust) { first, _, _ in
      try checkedPlan(first: first, cms: cms, trust: trust, now: Date())
    }
  }
  // Read-only presence check after an uncertain attempt. Does NOT establish
  // previous inventory retention or adopted expiry; never clears the write latch.
  static func candidatePresent(pairing: Data, cms: Data, trust: AppleTrust) throws -> Bool {
    try connection(pairing: pairing, trust: trust) { first, _, _ in
      let p = try Profile(trust.verified(cms), first.who, digest: hash(cms), now: Date())
      try trust.developer(p.cert, first.who.team)
      try check(first.who.build == "147" && p.coversInstalled
        && first.records.allSatisfy { $0.cert == p.cert }, .permission)
      return first.records.contains(p)
    }
  }
  // No mutation caller can bypass the plan checks or pass a command. Both
  // current reads and write/readback share the same pinned TLS connection.
  static func addRenewal(pairing: Data, cms: Data, trust: AppleTrust,
                         plan: RenewalPlan, permit: InstallPermit) throws {
    try connection(pairing: pairing, trust: trust) { first, profiles, reRead in
      let freshlyVerified = try checkedPlan(first: first, cms: cms, trust: trust, now: Date())
      try check(freshlyVerified == plan, .readback)
      let latest = try reRead()
      try ProfileAddition.execute(plan: freshlyVerified, live: latest, now: Date(),
        permit: permit, send: { try profiles.addProvisioningProfile(cms) },
        readback: reRead)
    }
  }
  private static func checkedPlan(first: Inventory, cms: Data, trust: AppleTrust, now: Date) throws -> RenewalPlan {
    let candidate = try Profile(trust.verified(cms), first.who, digest: hash(cms), now: now)
    try trust.developer(candidate.cert, first.who.team)
    return try RenewalPlan(before: first, candidate: candidate, now: now)
  }
  private static func connection<T>(pairing: Data, trust: AppleTrust,
    stage: (ProbeStage) -> Void = { _ in },
    operation: (Inventory, Link, () throws -> Inventory) throws -> T) throws -> T {
    stage(.file)
    let pair = try Pair(pairing)
    stage(.route)
    let lockdown = try Link(62078)
    stage(.session)
    let response = try lockdown.ask(
      [
        "Label": "RenewPhone", "Request": "StartSession", "HostID": pair.host,
        "SystemBUID": pair.buid,
      ], cap: 65536)
    try check(strictTrue(response["EnableSessionSSL"]) && response["SessionID"] is String, .pairing)
    stage(.tls)
    try lockdown.secure(pair)
    stage(.device)
    func value(_ key: String) throws -> String {
      guard
        let s = try lockdown.ask(["Label": "RenewPhone", "Request": "GetValue", "Key": key])[
          "Value"] as? String
      else { throw Stop.identity }
      return s
    }
    func service(_ type: String) throws -> Link {
      let r = try lockdown.ask(["Label": "RenewPhone", "Request": "StartService", "Service": type])
      // Only the installed-app metadata service may omit EnableServiceSSL.
      // The port itself must come from the pinned lockdown session. An
      // explicit negative or malformed flag is never a TLS retry signal.
      let localLookup = type == "com.apple.mobile.installation_proxy" && r["EnableServiceSSL"] == nil
      guard localLookup || strictTrue(r["EnableServiceSSL"]), let port = r["Port"] as? Int,
        (1024...65535).contains(port), port != 62078
      else { throw Stop.transport }
      let link = try Link(UInt16(port))
      if localLookup { link.restrictToLookup() }
      else { try link.secure(pair) }
      return link
    }
    try check(
      try value("ProductType") == "iPhone17,1" && value("ProductVersion") == "27.3", .identity)
    let device = try value("UniqueDeviceID")
    stage(.apps)
    let apps = try service("com.apple.mobile.installation_proxy")
    func lookup(_ options: Row) throws -> Row {
      if apps.lookupOnly && options["BundleIDs"] != nil {
        guard let ids = options["BundleIDs"] as? [String], ids.count == 1,
          ids[0].range(of: #"\Acom\.lgerkino\.app\.[A-Z0-9]{10}\z"#, options: .regularExpression) != nil
        else { throw Stop.identity }
      }
      guard
        let list = try apps.ask(["Command": "Lookup", "ClientOptions": options])["LookupResult"]
          as? Row
      else { throw Stop.readback }
      return list
    }
    func installed() throws -> Identity {
      let keys = try lookup(["ApplicationType": "User", "ReturnAttributes": ["CFBundleIdentifier"]])
        .keys.filter { $0 == baseID || $0.hasPrefix(baseID + ".") }
      guard keys.count == 1, let id = keys.first else { throw Stop.identity }
      let attrs = [
        "CFBundleIdentifier", "CFBundleVersion", "CFBundleShortVersionString", "TeamIdentifier",
        "ProfileValidated", "Entitlements",
      ]
      let rows = try lookup([
        "ApplicationType": "User", "BundleIDs": [id], "ReturnAttributes": attrs,
      ])
      guard rows.count == 1, let row = rows[id] as? Row, row["CFBundleIdentifier"] as? String == id
      else { throw Stop.identity }
      return try Identity(row, device: device)
    }
    stage(.identity)
    let before = try installed()
    stage(.profiles)
    let serviceProfiles = try service("com.apple.misagent")
    func inventory() throws -> Inventory {
      let result = try serviceProfiles.ask(
        ["MessageType": "CopyAll", "ProfileType": "Provisioning"], cap: 8_388_608)
      guard result["Status"] as? Int == 0, let blobs = result["Payload"] as? [Data] else {
        throw Stop.inventory
      }
      return try trust.collect(blobs, who: before, now: Date())
    }
    func reRead() throws -> Inventory {
      let result = try inventory()
      try check(try result == inventory() && before == installed() &&
        device == value("UniqueDeviceID"), .readback)
      return result
    }
    stage(.inventory)
    let first = try reRead()
    stage(.verified)
    return try operation(first, serviceProfiles, reRead)
  }
}
