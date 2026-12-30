import Foundation

#if SWIFT_PACKAGE
  import GuardC
#endif

private struct Pair {
  let host: String, buid: String, deviceCert: [UInt8], hostCert: [UInt8], key: [UInt8]
  init(_ bytes: Data) throws {
    try check((1...262144).contains(bytes.count), .pairing)
    let d = try plist(bytes)
    guard let h = d["HostID"] as? String, UUID(uuidString: h) != nil,
      let b = d["SystemBUID"] as? String, UUID(uuidString: b) != nil,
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
  init(_ port: UInt16) throws {
    guard let h = rd_open(port) else { throw Stop.transport }
    handle = h
  }
  deinit { rd_close(handle) }
  func secure(_ p: Pair) throws {
    try check(
      rd_tls(
        handle, p.deviceCert, p.deviceCert.count, p.hostCert, p.hostCert.count, p.key, p.key.count)
        == 1, .pairing)
  }
  func ask(_ r: Row, cap: Int = 1_048_576) throws -> Row {
    let d = try PropertyListSerialization.data(fromPropertyList: r, format: .xml, options: 0)
    var buf = [UInt8](repeating: 0, count: cap)
    let n = rd_exchange(handle, Array(d), d.count, &buf, cap)
    try check(n > 0, .transport)
    let response = try plist(Data(buf.prefix(Int(n))))
    try check(response["Error"] == nil, .transport)
    return response
  }
}
struct Live {
  let inventory: Inventory
  fileprivate init(_ i: Inventory) { inventory = i }
}
enum Probe {
  static func read(pairing: Data, trust: AppleTrust) throws -> Live {
    let pair = try Pair(pairing)
    let lockdown = try Link(62078)
    let response = try lockdown.ask(
      [
        "Label": "RenewPhone", "Request": "StartSession", "HostID": pair.host,
        "SystemBUID": pair.buid,
      ], cap: 65536)
    try check(strictTrue(response["EnableSessionSSL"]) && response["SessionID"] is String, .pairing)
    try lockdown.secure(pair)
    func value(_ key: String) throws -> String {
      guard
        let s = try lockdown.ask(["Label": "RenewPhone", "Request": "GetValue", "Key": key])[
          "Value"] as? String
      else { throw Stop.identity }
      return s
    }
    func service(_ type: String) throws -> Link {
      let r = try lockdown.ask(["Label": "RenewPhone", "Request": "StartService", "Service": type])
      guard strictTrue(r["EnableServiceSSL"]), let port = r["Port"] as? Int,
        (1024...65535).contains(port), port != 62078
      else { throw Stop.transport }
      let link = try Link(UInt16(port))
      try link.secure(pair)
      return link
    }
    try check(
      try value("ProductType") == "iPhone17,1" && value("ProductVersion") == "27.3", .identity)
    let device = try value("UniqueDeviceID")
    let apps = try service("com.apple.mobile.installation_proxy")
    func lookup(_ options: Row) throws -> Row {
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
    let before = try installed()
    let serviceProfiles = try service("com.apple.misagent")
    func inventory() throws -> Inventory {
      let result = try serviceProfiles.ask(
        ["MessageType": "CopyAll", "ProfileType": "Provisioning"], cap: 8_388_608)
      guard result["Status"] as? Int == 0, let blobs = result["Payload"] as? [Data] else {
        throw Stop.inventory
      }
      return try trust.collect(blobs, who: before, now: Date())
    }
    let first = try inventory()
    try check(
      try first == inventory() && before == installed() && device == value("UniqueDeviceID"),
      .readback)
    return Live(first)
  }
}
