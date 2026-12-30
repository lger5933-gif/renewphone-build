import LocalAuthentication
import Security
import SwiftUI
import UniformTypeIdentifiers

@main
struct RenewPhone: App {
  var body: some Scene { WindowGroup { Panel() } }
}

private enum Choice { case probe, profile, proof, localIPA }
private func localFile(_ url: URL, max: Int) throws -> Data {
  guard url.startAccessingSecurityScopedResource() else { throw Stop.consent }
  defer { url.stopAccessingSecurityScopedResource() }
  let v = try url.resourceValues(forKeys: [
    .isRegularFileKey, .isSymbolicLinkKey, .isUbiquitousItemKey, .fileSizeKey,
  ])
  guard url.isFileURL, v.isRegularFile == true, v.isSymbolicLink != true,
    v.isUbiquitousItem != true,
    let n = v.fileSize, (1...max).contains(n)
  else { throw Stop.consent }
  let f = try FileHandle(forReadingFrom: url)
  defer { try? f.close() }
  guard let data = try f.read(upToCount: max + 1), data.count == n else { throw Stop.consent }
  return data
}
private struct Panel: View {
  @Environment(\.scenePhase) var phase
  @State private var text = "自动续签已暂停。没有读取设备。"
  @State private var choice = Choice.probe
  @State private var picker = false
  @State private var busy = false
  @State private var confirm = false
  @State private var ack = false
  @State private var source: Data?
  @State private var fresh: Data?
  @State private var epoch = UUID()
  var body: some View {
    NavigationStack {
      Form {
        Section("开发测试 · 下载校验") {
          Text(text).font(.callout)
          if busy { ProgressView("正在请求或核验，请保持页面打开") }
          Text("此开发版不安装、不续期、不登录。配对文件含敏感密钥，仅选择「我的 iPhone」里的本人文件。不得发送给任何人。").font(.footnote)
        }
        Section("本机回环（旧 143 基线，暂不支持 147）") {
          Toggle("我已开启可信本机 VPN，授权本次只读查询", isOn: $ack)
          Button("选择本机配对文件并核对") {
            choice = .probe
            picker = true
          }.disabled(!ack)
        }
        Section("官方更新候选") {
          Button("核验并下载 147（约 40 MB）") { confirm = true }
          Button("选择本地官方 147 IPA 并校验") {
            choice = .localIPA
            picker = true
          }
          Text(source == nil ? "未暂存。仅向官方 GitHub 请求固定版本。" : "官方原包已在内存核验，未安装。")
        }
        Section("开发者密钥持有证明") {
          Text("需要新的 Apple 描述文件和本应用钥匙串中同一张证书的签名身份。仅签署一次性挑战，不能签 IPA。")
          Button("选择新的 .mobileprovision") {
            choice = .profile
            picker = true
          }.disabled(source == nil)
          Button("再次选择配对文件并授权验证") {
            choice = .proof
            picker = true
          }.disabled(!ack || source == nil || fresh == nil)
          Button("清空内存中的候选资料", role: .destructive) { clear() }
        }
      }.disabled(busy).navigationTitle("RenewPhone 2.8")
        .confirmationDialog("从 GitHub 获取官方发布清单和原始 IPA？", isPresented: $confirm) {
          Button("清单 + 原包校验下载") { run(nil, nil) }
          Button("直接下载固定 SHA256 的官方原包") { run(nil, nil, direct: true) }
        }
        .fileImporter(isPresented: $picker, allowedContentTypes: [.data]) { result in
          if case .success(let url) = result { run(choice, url) } else { clear() }
        }
        .onChange(of: phase) { _, s in if s == .background { clear() } }
    }
  }
  private func clear() {
    epoch = UUID()
    source = nil
    fresh = nil
    ack = false
    text = "已暂停。没有安装或更新。"
  }
  @MainActor private func run(_ kind: Choice?, _ url: URL?, direct: Bool = false) {
    guard !busy else { return }
    let ticket = epoch
    let ipa = source
    let profile = fresh
    let approved = ack
    busy = true
    text = "正在核对，自动续签仍暂停。"
    if kind != .profile { ack = false }
    Task {
      defer { busy = false }
      do {
        if kind == nil {
          let bytes: Data
          if direct { bytes = try await Release.fetchPinnedAsset(confirmed: true) }
          else { bytes = try await Release.fetch(confirmed: true) }
          guard epoch == ticket else { return }
          source = bytes
          fresh = nil
          text = "147 原包摘要一致。设备安装版本未改变。"
          return
        }
        guard let url = url, let dir = Bundle.main.resourceURL else { throw Stop.consent }
        if kind == .localIPA {
          let bytes = try await Task.detached {
            let b = try localFile(url, max: Release.length)
            try Release.validateDownloaded(b)
            return b
          }.value
          guard epoch == ticket, phase == .active else { throw Stop.paused }
          source = bytes
          fresh = nil
          text = "147 本地原包 SHA256 一致；未安装。"
          return
        }
        if kind == .profile {
          let b = try localFile(url, max: 1_048_576)
          _ = try AppleTrust(dir: dir).verified(b)
          fresh = b
          text = "Apple CMS 已核验。尚未匹配本机身份。"
          return
        }
        guard approved else { throw Stop.consent }
        let pair = try localFile(url, max: 262144)
        let trust = try AppleTrust(dir: dir)
        let live = try await Task.detached { try Probe.read(pairing: pair, trust: trust) }.value
        guard ticket == epoch, phase == .active else { throw Stop.paused }
        let i = live.inventory
        if kind == .probe {
          let match = i.matchesBaseline
          text =
            "读到 143 和 \(i.records.count) 份匹配描述文件。\(match ? "身份字段和授权一致。" : "低于历史数量、团队字段缺失或授权不一致，禁止签名。")实际使用的描述文件与期限未知，已暂停。"
          return
        }
        guard let ipa = ipa, let profile = profile else { throw Stop.paused }
        let auth = LAContext()
        guard
          try await auth.evaluatePolicy(
            .deviceOwnerAuthentication, localizedReason: "授权一次本地密钥持有证明，不安装应用"), ticket == epoch,
          phase == .active
        else { throw Stop.consent }
        let again = try await Task.detached { try Probe.read(pairing: pair, trust: trust) }.value
        guard ticket == epoch, phase == .active else { throw Stop.paused }
        try Owner.prove(first: live, second: again, profile: profile, trust: trust, ipa: ipa)
        fresh = nil
        text = "本地密钥挑战签名与验签通过。未签署 IPA，未续期。"
      } catch {
        guard ticket == epoch else { return }
        clear()
        switch error {
        case let problem as DownloadProblem:
          text = "下载或校验停止：" + problem.message
        case Stop.transport: text = "已暂停。请检查本机 VPN、设备解锁和服务 TLS。"
        case Stop.pairing: text = "已暂停。配对格式、设备证书或加密会话不匹配。"
        case Stop.source: text = "已暂停。官方来源请求或摘要核验失败。"
        case Stop.identity, Stop.permission, Stop.inventory, Stop.expired, Stop.readback:
          text = "已暂停。设备身份、权限、期限或两次回读不符合要求。"
        case Stop.untrusted: text = "已暂停。无法验证 Apple 描述文件、证书或本地同证书密钥。"
        default: text = "已暂停。未完成本机授权或核验。"
        }
      }
    }
  }
}

// No caller-supplied payload to sign, no shared access group and no key export.
private enum Owner {
  static func prove(first: Live, second: Live, profile: Data, trust: AppleTrust, ipa: Data) throws {
    let i = first.inventory
    try check(i == second.inventory, .readback)
    try Release.validate(ipa)
    let candidate = try Profile(trust.verified(profile), i.who, digest: hash(profile), now: Date())
    try i.candidate(candidate, now: Date())
    try trust.developer(candidate.cert, i.who.team)
    let query: [String: Any] = [
      kSecClass as String: kSecClassIdentity, kSecAttrLabel as String: "RenewPhone.Owner",
      kSecReturnRef as String: true, kSecMatchLimit as String: kSecMatchLimitOne,
      kSecAttrSynchronizable as String: false,
    ]
    var result: CFTypeRef?
    guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let result = result,
      CFGetTypeID(result) == SecIdentityGetTypeID()
    else { throw Stop.untrusted }
    let identity = result as! SecIdentity
    var cert: SecCertificate?
    var key: SecKey?
    guard SecIdentityCopyCertificate(identity, &cert) == errSecSuccess, let cert = cert,
      (SecCertificateCopyData(cert) as Data) == candidate.cert,
      let pub = SecCertificateCopyKey(cert),
      SecIdentityCopyPrivateKey(identity, &key) == errSecSuccess, let key = key
    else { throw Stop.untrusted }
    let challenge = Data(
      "RenewPhone/2.7/possession-only\n\(UUID().uuidString)\n\(Release.pin)\n\(candidate.digest)\n\(i.who.app)"
        .utf8)
    let alg = SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA256
    guard SecKeyIsAlgorithmSupported(key, .sign, alg),
      let signature = SecKeyCreateSignature(key, alg, challenge as CFData, nil),
      SecKeyVerifySignature(pub, alg, challenge as CFData, signature, nil)
    else { throw Stop.untrusted }
  }
}
