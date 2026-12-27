import Foundation

extension AppModel {
    // MARK: - Feedback

    /// `label` names what was copied ("Password", a field's title).
    func copy(_ value: String, label: String, policy: ClipboardPolicy = .secret) {
        Clipboard.copy(value, policy: policy)
        show(policy == .secret ? "\(label) copied · clears in 30s" : "\(label) copied", symbol: "doc.on.doc.fill")
    }

    func show(_ message: LocalizedStringResource, symbol: String = "checkmark.circle.fill") {
        show(verbatim: String(localized: message), symbol: symbol)
    }

    /// A message that's already localized (or comes from Rust).
    func show(verbatim message: String, symbol: String = "checkmark.circle.fill") {
        let toast = Toast(message: message, symbol: symbol)
        self.toast = toast
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(2.2))
            if self?.toast == toast { self?.toast = nil }
        }
    }

    func report(_ error: Error) {
        if case MobileError.Locked = error { return }
        if case Biometrics.Failure.cancelled = error { return }
        if case Biometrics.Failure.interrupted = error { return }
        alert = ErrorText.describe(error)
    }
}

/// Plain-English text for every error the app can show.
enum ErrorText {
    static func describe(_ error: Error) -> String {
        switch error {
        case let error as MobileError: describe(error)
        // Biometrics.Failure and KeychainError are LocalizedErrors.
        default: error.localizedDescription
        }
    }

    static func describe(_ error: MobileError) -> String {
        switch error {
        case .Locked: String(localized: "Deadbolt is locked.")
        case .NotInitialized: String(localized: "Deadbolt isn't set up here yet.")
        case .AlreadyInitialized: String(localized: "Deadbolt is already set up here.")
        case .WrongPassphrase: String(localized: "That passphrase isn't right.")
        case .InvalidBiometric: String(localized: "\(Biometrics.label) unlock needs to be turned on again.")
        case .VerificationRequired: String(localized: "\(Biometrics.label) is required to allow this request.")
        // Rust's own words, as it wrote them.
        case let .NotFound(message), let .InvalidInput(message), let .Forbidden(message),
             let .Conflict(message), let .Expired(message), let .Corrupt(message), let .Io(message):
            message
        case let .Network(message): String(localized: "Network: \(message)")
        }
    }
}
