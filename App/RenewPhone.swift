import Darwin
import PlayProxy
import Combine
import LocalAuthentication
import SwiftUI
import UniformTypeIdentifiers
import UIKit

@main
struct RenewPhone: App {
  var body: some Scene { WindowGroup { Panel() } }
}

private enum Choice { case profile, pairing, inspect, ipa }

private enum FileIssue: Error {
  case access, location, type, empty, oversized, changed, read
}

private func localFile(_ url: URL, max: Int) throws -> Data {
  do {
    return try readLocalFile(url, max: max)
  } catch let issue as FileIssue {
    throw issue
  } catch {
    throw FileIssue.read
  }
}

private func readLocalFile(_ url: URL, max: Int) throws -> Data {
  guard url.isFileURL else { throw FileIssue.location }
  let scoped = url.startAccessingSecurityScopedResource()
  defer { if scoped { url.stopAccessingSecurityScopedResource() } }
  // No security-scoped grant is necessary for the app's *own* Documents.
  // For all other providers require the picker-issued local permission.
  let own = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first?
    .resolvingSymlinksInPath().standardizedFileURL.path
  let chosen = url.resolvingSymlinksInPath().standardizedFileURL.path
  guard scoped || (own.map { chosen.hasPrefix($0 + "/") } ?? false) else { throw FileIssue.access }
  let v = try url.resourceValues(forKeys: [
    .volumeIsLocalKey, .isRegularFileKey, .isSymbolicLinkKey, .isUbiquitousItemKey, .fileSizeKey,
  ])
  guard v.isUbiquitousItem != true, v.volumeIsLocal == true else { throw FileIssue.location }
  guard v.isRegularFile == true, v.isSymbolicLink != true else { throw FileIssue.type }
  guard let n = v.fileSize else { throw FileIssue.read }
  guard n > 0 else { throw FileIssue.empty }
  guard n <= max else { throw FileIssue.oversized }
  let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
  guard fd >= 0 else {
    if errno == EACCES || errno == EPERM { throw FileIssue.access }
    throw FileIssue.read
  }
  let f = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
  defer { try? f.close() }
  var before = stat()
  guard fstat(fd, &before) == 0, before.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
        before.st_size == off_t(n) else { throw FileIssue.changed }
  var data = Data()
  while data.count <= max {
    guard let part = try f.read(upToCount: min(65536, max + 1 - data.count)),
          !part.isEmpty else { break }
    data.append(part)
  }
  var after = stat()
  guard data.count == n, fstat(fd, &after) == 0,
        before.st_dev == after.st_dev, before.st_ino == after.st_ino,
        before.st_size == after.st_size,
        before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
        before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec
  else { throw FileIssue.changed }
  return data
}

private final class ForegroundInvalidation {
  private var observers: [NSObjectProtocol] = []
  init(permit: InstallPermit) {
    let center = NotificationCenter.default
    for name in [UIApplication.willResignActiveNotification, UIApplication.didEnterBackgroundNotification,
                 UIScene.willDeactivateNotification, UIScene.didEnterBackgroundNotification] {
      observers.append(center.addObserver(forName: name, object: nil, queue: nil) { _ in
        permit.invalidate()
      })
    }
  }
  deinit { for observer in observers { NotificationCenter.default.removeObserver(observer) } }
}

private struct ProbeFailure: Error { let stage: ProbeStage; let cause: Error }

private struct Prepared {
  let cms: Data
  let pairing: Data
  let plan: RenewalPlan
}

private struct Panel: View {
  @Environment(\.scenePhase) var phase
  @AppStorage("RenewPhone29.pendingProfileWrite") private var unresolved = false
  @State private var text = "尚未读设备。不会自动安装或续签。"
  @State private var choice: Choice = .profile
  @State private var picker = false
  @State private var busy = false
  @State private var vpn = false
  @State private var wireGuard = true
  @State private var tunnel = PlayProxy()
  @State private var loopbackStarted = false
  @State private var cleanup: Task<Void, Never>?
  @State private var snapshot: Inventory?
  @State private var routeChecked = false
  @State private var packageStatus = "仅核对 147 原包，不安装。"

  @State private var confirming = false
  @State private var cms: Data?
  @State private var prepared: Prepared?
  @State private var epoch = UUID()
  @State private var permit: InstallPermit?
  @State private var auth: LAContext?

  var body: some View {
    NavigationStack {
      Form {
        Section {
          Label("Lgerkino 2.7.147", systemImage: "film.stack").font(.headline)
          Text(text).font(.callout).textSelection(.enabled)
          if busy { ProgressView("核验中，请保持前台") }
          if unresolved {
            Label("上次写入未确认，已锁定添加操作。只能只读核对。", systemImage: "lock.fill")
              .foregroundStyle(.red)
          }
        } footer: {
          Text("仅添加 Apple 签发的描述文件。不会吊销证书、卸载或覆盖应用。")
        }
        connectionSection
        if let i = snapshot { inventorySection(i) }
        Section("2 · 无需签名私钥") {
          Text("在已登录的 SideInstaller → 工具 → 开发者门户 → App IDs，选择已安装的完整标识并保存描述文件到「我的 iPhone」。只保存文件，遇到撤销或重新签名提示请取消。").font(.footnote)
          Button("选择新 .mobileprovision") { choice = .profile; picker = true }
          if cms != nil { Label("Apple 签名已核验", systemImage: "checkmark.seal") }
          Button(unresolved ? "选择配对文件，只读核对候选" : "选择配对文件并预览续期") {
            choice = .pairing
            picker = true
          }.disabled(!vpn || cms == nil)
        }
        if let p = prepared {
          Section("3 · 请核对并明确授权") {
            Text("已装版本 147；证书、设备、完整签名权限和新旧描述文件均匹配。")
            LabeledContent("现有文件数", value: "\(p.plan.before.records.count)")
            LabeledContent("现有文件最晚到期", value: p.plan.previousLatest.formatted(date: .abbreviated, time: .shortened))
            LabeledContent("新文件到期", value: p.plan.candidate.end.formatted(date: .abbreviated, time: .shortened))
            Text("只添加这一份描述文件，不删除旧文件，不吊销证书，不重装、不覆盖应用。这里无法证明系统实际采用哪个描述文件，也不能预先保证有效期延长。")
              .font(.footnote)
            Button("授权：只添加新描述文件") { confirming = true }
              .disabled(unresolved || !vpn)
          }
        }
        Section("官方原包核对") {
          Text(packageStatus).font(.footnote)
          Button("下载并校验 147 原包") { verifyPackage(nil) }
          Button("校验本地 IPA") { choice = .ipa; picker = true }
        }
        Button("关闭回环并清除暂存", role: .destructive) { clear() }
      }
      .disabled(busy)
      .navigationTitle("RenewPhone 2.9.2 · 298")
      .navigationBarTitleDisplayMode(.inline)
      .confirmationDialog("确认仅向本机添加已预览的描述文件？", isPresented: $confirming, titleVisibility: .visible) {
        Button("确认添加并进行生物识别") { add() }
        Button("取消", role: .cancel) { }
      }
      .fileImporter(isPresented: $picker, allowedContentTypes: [.data]) { result in
        if case .success(let url) = result { select(choice, url) }
        else { clear() }
      }
      .onChange(of: phase) { _, next in
        if next == .background || (next != .active && permit != nil) { clear() }
      }
      .onReceive(NotificationCenter.default.publisher(for: UIApplication.willResignActiveNotification)) { _ in
        // Face ID can temporarily resign active before a permit is created.
        // Once the gate exists, invalidation is immediate on lifecycle exit.
        if permit != nil { clear() }
      }
      .onReceive(NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification)) { _ in
        clear()
      }
    }
  }

  @MainActor private func clear() {
    let previous = tunnel
    tunnel = PlayProxy()
    loopbackStarted = false
    let pending = cleanup
    cleanup = Task { @MainActor in
      await pending?.value
      await previous.stopLoopback()
    }
    snapshot = nil
    packageStatus = "仅核对 147 原包，不安装。"
    routeChecked = false
    let mayHaveSent = permit?.hasBegun ?? false
    permit?.invalidate()
    auth?.invalidate()
    epoch = UUID()
    prepared = nil
    cms = nil
    vpn = false
    confirming = false
    if mayHaveSent || unresolved {
      text = "已暂停。写入可能已经发送；正在核对或状态未知，禁止自动重试。"
    } else {
      text = "已暂停，暂存清空。"
    }
  }

  private var connectionSection: some View {
    Section("1 · 连接这台 iPhone") {
      Picker("本机隧道", selection: $wireGuard) {
        Text("WireGuard").tag(true)
        Text("外部回环 VPN").tag(false)
      }.pickerStyle(.segmented).onChange(of: wireGuard) { _, _ in clear() }
      if wireGuard {
        Text("连接 Wi-Fi，在 WireGuard 开启 RenewPhone 或 SideStore 本机配置，再返回这里。请关闭其他回环服务。")
          .font(.footnote)
        Link("获取标准 WireGuard 回环配置", destination: URL(string: "https://github.com/SideStore/SideStore/releases/download/0.3.1/SideStore.conf")!)
      }
      Button { testConnection() } label: {
        Label(routeChecked ? "重新检测本机端口" : "检测本机连接", systemImage: "network")
      }
      if routeChecked {
        Label("上次检测端口可达，配对需另行核验", systemImage: "checkmark.circle").font(.footnote)
      }
      Text("配对和描述文件服务必须通过 TLS 验证。系统未为应用查询提供 TLS 时，仅在本机隧道读取应用信息。").font(.footnote)
      Toggle("授权用本人配对文件查询这台 iPhone", isOn: $vpn)
        .onChange(of: vpn) { _, enabled in
          if !enabled { prepared = nil; snapshot = nil; confirming = false }
        }
      Button("选择配对文件，只读检查") { choice = .inspect; picker = true }.disabled(!vpn)
      Text("选择「我的 iPhone」内已有的 iLoader 配对文件，需含 Lockdown 记录。不要上传、发送或选用网盘文件。").font(.footnote)
    }
  }

  private func inventorySection(_ i: Inventory) -> some View {
    Section("只读检查结果") {
      Label("配对及描述文件 TLS 验证通过", systemImage: "checkmark.shield").foregroundStyle(.green)
      LabeledContent("安装版本", value: "2.7." + i.who.build)
      Text(i.who.bundle).font(.caption.monospaced()).textSelection(.enabled)
      LabeledContent("描述文件", value: String(i.records.count))
      LabeledContent("当前有效且授权匹配", value: String(i.records.filter { $0.coversInstalled && $0.end > Date() }.count))
      if let end = i.records.map(\.end).max() {
        LabeledContent("清单最晚到期", value: end.formatted(date: .abbreviated, time: .shortened))
      }
      Text("仅为上次读取结果，系统实际采用的文件未知。").font(.footnote)
    }
  }

  @MainActor private func startRoute(_ ticket: UUID) async throws {
    guard ticket == epoch, phase == .active else { throw Stop.paused }
    await cleanup?.value
    guard ticket == epoch, phase == .active else { throw Stop.paused }
    if wireGuard && !loopbackStarted {
      await PlayProxyLogger.shared.setCallback { _, _ in }
      guard ticket == epoch else { throw Stop.paused }
      try await tunnel.startLoopback()
      guard ticket == epoch else { throw Stop.paused }
      loopbackStarted = true
    }
    guard ticket == epoch, phase == .active else { throw Stop.paused }
    for _ in 0..<40 {
      if rd_interface() != 0 { return }
      try await Task.sleep(nanoseconds: 100_000_000)
      guard ticket == epoch, phase == .active else { throw Stop.paused }
    }
    guard rd_interface() != 0 else { throw Stop.noInterface }
  }

  @MainActor private func testConnection() {
    guard !busy else { return }
    let ticket = epoch
    routeChecked = false
    prepared = nil
    snapshot = nil
    busy = true
    text = "正在检测本机回环，不发送配对资料。"
    Task {
      defer { busy = false }
      do {
        try await startRoute(ticket)
        var code = await Task.detached { rd_probe_port() }.value
        guard ticket == epoch, phase == .active else { throw Stop.paused }
        if code != 0 {
          text = "隧道接口已找到，等待本机端口就绪，1 秒后重试。"
          try await Task.sleep(nanoseconds: 1_000_000_000)
          guard ticket == epoch, phase == .active else { throw Stop.paused }
          code = await Task.detached { rd_probe_port() }.value
        }
        guard ticket == epoch, phase == .active else { throw Stop.paused }
        if code != 0 {
          let reason: String
          switch code {
          case ECONNREFUSED: reason = "设备拒绝连接"
          case ETIMEDOUT: reason = "连接超时"
          case ENETUNREACH, EHOSTUNREACH: reason = "路由不可达"
          case EACCES, EPERM: reason = "系统禁止访问，请检查本地网络权限"
          default: reason = "连接失败"
          }
          text = "本机 10.7.0.1:62078 两次检测失败。"+reason+"（错误码 "+String(code)+"）。请在 WireGuard 中确认已开启本机回环配置。"
          return
        }
        guard ticket == epoch else { return }
        routeChecked = true
        text = "本机端口可达。请选择配对文件，只读检查应用和描述文件。"
      } catch {
        if ticket == epoch { show(error) }
      }
    }
  }

  @MainActor private func verifyPackage(_ url: URL?) {
    guard !busy else { return }
    let ticket = epoch
    busy = true
    prepared = nil
    packageStatus = "校验中…"
    Task {
      defer { busy = false }
      do {
        try await Task.detached {
          if let url {
            try Release.validateDownloaded(localFile(url, max: Release.length))
          } else {
            _ = try await Release.fetch(confirmed: true)
          }
        }.value
        if ticket == epoch { packageStatus = "官方 147 原包大小、SHA-256 均一致，未安装。" }
      } catch {
        if ticket == epoch { packageStatus = (error as? DownloadProblem)?.message ?? "读取或校验失败，请检查本地原包。" }
      }
    }
  }

  @MainActor private func select(_ kind: Choice, _ url: URL) {
    guard !busy, phase == .active else { return }
    if kind == .ipa { verifyPackage(url); return }
    prepared = nil
    let ticket = epoch
    let approved = vpn
    let prior = cms
    let observeOnly = unresolved
    busy = true
    text = "正在核验选中的本机文件…"
    Task {
      defer { busy = false }
      do {
        guard let dir = Bundle.main.resourceURL else { throw Stop.untrusted }
        let trust = try AppleTrust(dir: dir)
        if kind == .profile {
          cms = nil
          let bytes = try await Task.detached {
            let b = try localFile(url, max: 1_048_576)
            _ = try trust.verified(b)
            return b
          }.value
          guard ticket == epoch, phase == .active else { throw Stop.paused }
          cms = bytes
          text = "Apple CMS 已验证。选择本机配对文件以核对设备和候选。"
          return
        }
        guard approved else { throw Stop.consent }
        snapshot = nil
        let pairing = try await Task.detached { try localFile(url, max: 262144) }.value
        try await startRoute(ticket)
        if kind == .inspect {
          let info = try await Task.detached {
            var last = ProbeStage.file
            do {
              return try Probe.read(pairing: pairing, trust: trust) { last = $0 }
            } catch { throw ProbeFailure(stage: last, cause: error) }
          }.value
          guard ticket == epoch, phase == .active else { throw Stop.paused }
          snapshot = info.inventory
          routeChecked = true
          text = "已完成只读检查。没有发送添加请求。"
          return
        }
        guard let bytes = prior else { throw Stop.consent }
        if observeOnly {
          let present = try await Task.detached {
            try Probe.candidatePresent(pairing: pairing, cms: bytes, trust: trust)
          }.value
          guard ticket == epoch, phase == .active else { throw Stop.paused }
          cms = nil
          text = present
            ? "候选文件在本机列表中，与当前签名权限一致；无法证明系统采用，也无法证明之前的旧文件全部保留。仍禁止写入。"
            : "本次完整只读核对未找到候选，先前结果仍未知，禁止重复添加。"
        } else {
          let plan = try await Task.detached {
            try Probe.prepareRenewal(pairing: pairing, cms: bytes, trust: trust)
          }.value
          guard ticket == epoch, phase == .active else { throw Stop.paused }
          snapshot = plan.before
          prepared = Prepared(cms: bytes, pairing: pairing, plan: plan)
          text = "预览通过。未发送任何添加请求；请查看详细有效期，另行授权。"
        }
      } catch {
        guard ticket == epoch else { return }
        prepared = nil
        show(error)
      }
    }
  }

  @MainActor private func add() {
    guard !busy, !unresolved, vpn, phase == .active,
          UIApplication.shared.applicationState == .active,
          let p = prepared, let dir = Bundle.main.resourceURL
    else { return }
    let ticket = epoch
    let context = LAContext()
    auth = context
    busy = true
    text = "等待本机生物识别确认。尚未写入。"
    Task {
      defer { busy = false; auth = nil; permit = nil; prepared = nil; cms = nil; vpn = false }
      var gate: InstallPermit?
      do {
        var unavailable: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &unavailable),
              try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                localizedReason: "仅向本机添加已经预览的 Apple 描述文件，不重新安装或删除应用"),
              ticket == epoch, phase == .active,
              UIApplication.shared.applicationState == .active
        else { throw Stop.consent }
        let trust = try AppleTrust(dir: dir)
        let g = InstallPermit(afterUserAuthentication: true)
        let foreground = ForegroundInvalidation(permit: g)
        gate = g
        permit = g
        guard ticket == epoch, phase == .active,
              UIApplication.shared.applicationState == .active else {
          throw Stop.paused
        }
        // Conservative latch before starting worker. If the app is interrupted,
        // next launch does not assume a successful write or attempt another.
        unresolved = true
        text = "认证通过，正在同一可信连接复核并准备只添加描述文件。不要切换 VPN。"
        try await Task.detached {
          // Retain synchronous lifecycle invalidation through the worker.
          defer { withExtendedLifetime(foreground) {} }
          try Probe.addRenewal(pairing: p.pairing, cms: p.cms, trust: trust, plan: p.plan, permit: g)
        }.value
        unresolved = false
        snapshot = nil
        text = "新描述文件已添加并回读一致，原有文件均保留且已装身份未变。实际采用和到期日仍未知；请在旧文件最晚到期后验证能否启动。"
      } catch {
        if gate?.hasBegun == true {
          unresolved = true
          text = "添加请求可能已发送；未能完整回读确认。保留原数据，不重试、不卸载。只能只读核对。"
        } else {
          unresolved = false
          if ticket == epoch { show(error) }
          else { text = "前台状态已改变，添加请求未开始。已暂停。" }
        }
      }
    }
  }

  @MainActor private func show(_ error: Error) {
    if let failure = error as? ProbeFailure {
      show(failure.cause)
      text = failure.stage.rawValue + "未通过。" + text
      return
    }
    switch error {
    case is PlayProxyError:
      text = "无法启动本机回环。请关闭其他使用 51820 端口的回环服务。"
    case Stop.noInterface:
      text = "没有找到唯一的本机隧道。请检查 WireGuard 本机配置和 VPN 开关。"
    case Stop.pairing:
      text = "请确认使用本机有效的 Lockdown 配对记录。仅远程配对的文件不适用。"
    case SessionIssue.timeout:
      text = "端口已连接，等待配对回复超时。请保持前台，确认没有其他回环服务占用。"
    case SessionIssue.disconnected:
      text = "设备在返回配对结果前断开连接。请保持解锁，稍后再试。"
    case SessionIssue.rejectedHost:
      text = "设备不认可此配对记录。请在「我的 iPhone」选择这台手机当前有效的配对文件。"
    case SessionIssue.locked:
      text = "设备要求解锁。请解锁后重新只读检查。"
    case SessionIssue.refused:
      text = "设备已回复并拒绝建立会话。请保留现有配对记录。"
    case SessionIssue.noReply:
      text = "未收到完整配对回复。请重新检测本机端口。"
    case Stop.transport:
      text = "设备服务未响应或拒绝请求。请解锁手机，确认 Wi-Fi 与隧道已连接并允许本地网络访问。"
    case Stop.duplicate, Stop.oldProfile:
      text = "已存在该描述文件或有效期没有延长。请从原 App ID 获取更新的文件。"
    case Stop.incompatible:
      text = "新旧证书、权限范围或设备列表不一致。请保留原证书，不要重新签名。"
    case Stop.noActive:
      text = "未找到仍有效且完整覆盖当前权限的旧描述文件。已停止。"
    case FileIssue.access:
      text = "无法访问所选文件，请重新选择并允许访问。"
    case FileIssue.location:
      text = "无法确认文件位于本地存储，请从「我的 iPhone」选择已下载的文件。"
    case FileIssue.type:
      text = "请选择普通文件，不能选择文件夹或符号链接。"
    case FileIssue.empty:
      text = "所选文件为空，请重新导出。"
    case FileIssue.oversized:
      text = "文件超过大小限制，请检查所选文件是否正确。"
    case FileIssue.changed:
      text = "文件读取不完整或已发生变化，请等待保存完成后重新选择。"
    case FileIssue.read:
      text = "无法读取文件属性或内容，请确认文件可用后重试。"
    case Stop.consent:
      text = "请先授权本次操作。"
    case Stop.identity:
      text = "设备、系统或已装应用不符合 147 基线。请保留原应用，不要卸载或重装。"
    case Stop.inventory, Stop.permission, Stop.expired, Stop.readback:
      text = "停止。候选需与已装 147 的完整权限、证书、设备、现有文件严格一致并具有更新期限。未发送添加请求。"
    case Stop.untrusted:
      text = "停止。Apple CMS 或开发者证书链未通过。未发送添加请求。"
    default:
      text = "停止。未完成本机文件授权、核验或生物识别。未发送添加请求。"
    }
  }
}
