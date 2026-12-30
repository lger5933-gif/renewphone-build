import Foundation
import CryptoKit

// Only a standalone macOS smoke test for the download module, not the iOS signing path.
enum Stop: Error { case source, consent, paused }
typealias Row = [String: Any]
let baseID = "com.lgerkino.app"
func check(_ value: Bool, _ failure: Stop) throws { if !value { throw failure } }
func hash(_ value: Data) throws -> String {
  SHA256.hash(data: value).map { String(format: "%02x", $0) }.joined()
}

@main struct ReleaseSmoke {
  static func main() async throws {
    do {
      _ = try await Release.fetchPinnedAsset(confirmed: false)
      fatalError("missing confirmation was accepted")
    } catch Stop.consent {}
    do {
      try Release.validateDownloaded(Data())
      fatalError("empty IPA was accepted")
    } catch let problem as DownloadProblem {
      precondition(problem.reason == "Length mismatch")
    }
    do { let bytes = try await Release.fetch(confirmed: true)
      try Release.validateDownloaded(bytes)
      precondition(bytes.count == Release.length)
      var altered = bytes
      altered[4096] ^= 1
      do {
        try Release.validateDownloaded(altered)
        fatalError("altered IPA accepted")
      } catch let problem as DownloadProblem {
        precondition(problem.reason == "SHA256 mismatch")
      }
      print("PASS: manifest + fixed asset + local validation; wrong size and hash rejected")
    } catch let problem as DownloadProblem {
      print("FAIL: " + problem.message)
      throw problem
    }
  }
}
