import Foundation

enum AppPhase: Equatable {
    case starting, welcome, locked, unlocked
}

/// How a Face ID change ended: done, the user cancelled the prompt, iOS
/// interrupted it (a call, the app leaving), or an error to show where the
/// change was asked for.
enum FaceIDChange: Equatable {
    case done, cancelled, interrupted
    case failed(String)
}

struct Toast: Identifiable, Equatable {
    let id = UUID()
    let message: String
    var symbol = "checkmark.circle.fill"
}

/// A sheet that opens without a tap on what's on screen: one at a time,
/// under `AppModel.updatePresentations`'s rule.
enum AutoSheet: Identifiable, Equatable {
    case pairing(PairingLink)
    case otpLink(OtpLink)
    case credentialImport(CredentialImportRequest)
    case approval(MobilePendingApproval)
    case remoteUnlock(MobilePendingRemoteUnlock)
    case main(MainSheet)

    var id: String {
        switch self {
        case let .pairing(link): "pairing-\(link.id)"
        case let .otpLink(link): "otp-\(link.id)"
        case let .credentialImport(request): "import-\(request.id)"
        case let .approval(approval): "approval-\(approval.reqId)"
        case let .remoteUnlock(unlock): "remote-unlock-\(unlock.reqId)"
        case let .main(sheet): "main-\(sheet.rawValue)"
        }
    }
}

/// A sheet MainTabs opens by itself: what a Shortcut, quick action or
/// control asked for, or the first-run AutoFill offer.
enum MainSheet: String, Identifiable, Equatable {
    case generator, scanCode, autofillOffer

    var id: String { rawValue }
}

struct SyncStatus: Equatable {
    var finishedAt: Date
    var drained: UInt32
    var rejected: UInt32
    var pulled: UInt32
    var pushed: UInt32
    var anomalies: [String]
    var failures: [String]
    var packExpiry: Date?
    /// Other devices this sync asked directly, and how many answered.
    var devicesTried = 0
    var devicesReached = 0
    /// A vault's remote store was part of this sync.
    var usedRemote = false

    /// A manual sync's toast: plain "Synced" only when everything it tried
    /// worked. No other devices and no remote is nothing to report.
    var summary: LocalizedStringResource {
        if !failures.isEmpty || !anomalies.isEmpty { return "Synced with problems" }
        guard !isClean else { return "Synced" }
        if devicesReached == 0, !usedRemote { return "No devices reachable" }
        return "Synced with \(devicesReached) of \(devicesTried) devices"
    }

    var isClean: Bool { failures.isEmpty && anomalies.isEmpty && devicesReached >= devicesTried }
}
