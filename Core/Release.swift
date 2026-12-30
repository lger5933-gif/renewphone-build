import Foundation

#if canImport(FoundationNetworking)
  import FoundationNetworking
#endif

enum Release {
  static let index = URL(
    string:
      "https://raw.githubusercontent.com/lger5933-gif/lgerkino-releases/b6cc6253cc722e1c880705c3c38caeab3477c1e5/apps.json"
  )!
  static let ipa = URL(
    string:
      "https://github.com/lger5933-gif/lgerkino-releases/releases/download/v2.7.147-b147/Lgerkino-v2.7.147-b147.ipa"
  )!
  static let pin = "817381a3245705d18dcf3131991548dca01b4a94bdbffe3558956efe6a824f68"
  static let length = 40_256_471
  static func manifest(_ data: Data) throws {
    try check(
      try hash(data) == "14745c5faa7298da6e4b87bc13ddfd0378a33eb895d796906a912a4cd2b41397", .source)
    guard let json = try JSONSerialization.jsonObject(with: data) as? Row,
      let apps = json["apps"] as? [Row], apps.count == 1,
      apps[0]["bundleIdentifier"] as? String == baseID,
      let versions = apps[0]["versions"] as? [Row]
    else { throw Stop.source }
    let matches = versions.filter { $0["buildVersion"] as? String == "147" }
    try check(
      matches.count == 1 && matches[0]["version"] as? String == "2.7.147"
        && matches[0]["sha256"] as? String == pin && matches[0]["size"] as? Int == length, .source)
  }
  static func validate(_ data: Data) throws {
    try check(data.count == length, .source)
    try check(try hash(data) == pin, .source)
  }
  static func allows(_ url: URL, asset: Bool) -> Bool {
    guard url.scheme == "https", url.port == nil, url.user == nil, url.password == nil,
      url.fragment == nil
    else { return false }
    if !asset { return url == index }
    return url == ipa
      || (url.host == "release-assets.githubusercontent.com"
        && url.path.hasPrefix("/github-production-release-asset/"))
  }
  static func fetch(confirmed: Bool) async throws -> Data {
    try check(confirmed, .consent)
    try manifest(try await PublicDownload.shared.read(false))
    let bytes = try await PublicDownload.shared.read(true)
    try validate(bytes)
    return bytes
  }
}
// One process-lifetime ephemeral session. Serial delegate queue, bounded body,
// no request parameters from the device or the third-party mirror in apps.json.
private final class PublicDownload: NSObject, URLSessionDataDelegate, @unchecked Sendable {
  private var data = Data(), asset = false, redirects = 0
  private var continuation: CheckedContinuation<Data, Error>?
  static let shared = PublicDownload()
  private let queue: OperationQueue = {
    let q = OperationQueue()
    q.maxConcurrentOperationCount = 1
    return q
  }()
  // Avoid a per-task teardown race in Linux swift-corelibs Foundation.
  // The session never receives any pairing, profile or account data.
  private lazy var session: URLSession = {
    let cfg = URLSessionConfiguration.ephemeral
    cfg.urlCache = nil
    cfg.httpCookieStorage = nil
    cfg.urlCredentialStorage = nil
    cfg.httpShouldSetCookies = false
    cfg.timeoutIntervalForRequest = 15
    cfg.timeoutIntervalForResource = 150
    return URLSession(configuration: cfg, delegate: self, delegateQueue: queue)
  }()
  func read(_ asset: Bool) async throws -> Data {
    try await withCheckedThrowingContinuation { c in
      queue.addOperation { [self] in
        guard continuation == nil else {
          c.resume(throwing: Stop.paused)
          return
        }
        continuation = c
        self.asset = asset
        redirects = 0
        session.dataTask(with: asset ? Release.ipa : Release.index).resume()
      }
    }
  }
  func urlSession(
    _ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
  ) {
    redirects += 1
    guard asset, redirects == 1, let u = request.url, Release.allows(u, asset: true),
      u != Release.ipa
    else {
      completionHandler(nil)
      return
    }
    completionHandler(URLRequest(url: u))
  }
  private var maxCount: Int { asset ? Release.length : 1_048_576 }
  func urlSession(
    _ s: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
  ) {
    guard let r = response as? HTTPURLResponse, r.statusCode == 200, let u = r.url,
      Release.allows(u, asset: asset), r.expectedContentLength <= Int64(maxCount)
    else {
      completionHandler(.cancel)
      return
    }
    completionHandler(.allow)
  }
  func urlSession(_ s: URLSession, dataTask: URLSessionDataTask, didReceive d: Data) {
    if data.count + d.count > maxCount {
      dataTask.cancel()
      return
    }
    data.append(d)
  }
  func urlSession(_ s: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
    defer {
      continuation = nil
      data = Data()
    }
    if error != nil || (task.response as? HTTPURLResponse)?.statusCode != 200 {
      continuation?.resume(throwing: Stop.source)
    } else {
      continuation?.resume(returning: data)
    }
  }
}
