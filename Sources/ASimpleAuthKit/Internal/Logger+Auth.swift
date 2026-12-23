import Foundation
import os

extension Logger {
    static let auth = Logger(subsystem: "ASimpleAuthKit", category: "auth")

    /// Logs only the error's domain and code: Firebase and Google put emails and tokens in the description and userInfo.
    func failure(_ action: String, _ error: Error) {
        let error = error as NSError
        self.error("\(action, privacy: .public) failed: \(error.domain, privacy: .public) \(error.code, privacy: .public)")
    }
}
