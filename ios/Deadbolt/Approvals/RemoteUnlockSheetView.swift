import SwiftUI

/// A cross-device remote unlock request (`deadbolt/unlock/1`) from a locked
/// member device (e.g. headless Linux). Approving always requires a fresh
/// Face ID check; Deny signs and sends immediately.
struct RemoteUnlockSheetView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.isSceneCaptured) private var isCaptured
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @State private var current: MobilePendingRemoteUnlock
    @State private var inFlight: Decision?
    @State private var error: String?

    private enum Decision { case allow, deny }

    init(unlock: MobilePendingRemoteUnlock) {
        _current = State(initialValue: unlock)
    }

    private var submitting: Bool { inFlight != nil }
    private var deviceName: String { ApprovalDisplay.clean(current.targetDeviceName, limit: 80) }
    private var callerText: String { ApprovalDisplay.clean(current.caller, limit: 120) }
    private var canAllow: Bool { !SceneCapture.hides(isCaptured) }
    private var inlineActions: Bool { dynamicTypeSize.isAccessibilitySize && !SceneCapture.hides(isCaptured) }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack {
                        Spacer()
                        Text(current.verifyCode)
                            .font(.code(.largeTitle, weight: .bold))
                            .tracking(6)
                            .padding(.vertical, 8)
                            .accessibilityLabel("Verification code \(current.verifyCode)")
                        Spacer()
                    }
                } header: {
                    header
                } footer: {
                    Text("Check that this code matches what \(deviceName) is showing.")
                }

                if !callerText.isEmpty {
                    Section("Caller-supplied · not verified") {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Requested by")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text("“\(callerText)”")
                                .font(.code(.footnote))
                                .foregroundStyle(.primary)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .padding(.vertical, 2)
                        .accessibilityElement(children: .combine)
                        .accessibilityLabel("Requested by, supplied by the caller: \(callerText)")
                    }
                }

                if inlineActions {
                    Section {
                        actions
                            .labelStyle(.titleOnly)
                            .padding(.vertical, 8)
                            .listRowInsets(EdgeInsets())
                            .listRowBackground(Color.clear)
                    }
                }
            }
            .hiddenWhileCaptured(.block)
            .scrollEdgeEffectStyle(.hard, for: .bottom)
            .safeAreaBar(edge: .bottom) {
                if !inlineActions {
                    actions
                        .frame(maxWidth: 640)
                        .padding(.horizontal, 20)
                        .padding(.top, 12)
                        .padding(.bottom, 8)
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Not now") { dismiss() }
                        .disabled(submitting)
                }
            }
            .navigationBarTitleDisplayMode(.inline)
        }
        .interactiveDismissDisabled(submitting)
        .trackedSheet(busy: submitting, opensItself: true)
        .onChange(of: model.remoteUnlocks.map(\.reqId)) { _, pending in
            if !submitting, !pending.contains(current.reqId) { dismiss() }
        }
        .task(id: "\(current.expiresUnix)|\(submitting)") {
            guard !submitting else { return }
            let left = Double(current.expiresUnix) - Date().timeIntervalSince1970
            if left > 0 { try? await Task.sleep(for: .seconds(left)) }
            guard !Task.isCancelled, !submitting else { return }
            dismiss()
        }
    }

    private var header: some View {
        ExpiryCountdown(expires: current.expiresUnix, onExpire: { if !submitting { dismiss() } }) { left in
            let total = max(1, Double(current.expiresUnix) - Double(current.issuedUnix))
            VStack(spacing: 14) {
                ZStack {
                    CountdownRing(progress: left / total, lineWidth: 3)
                    Image(systemName: "lock.open.fill")
                        .font(.title)
                        .foregroundStyle(.tint)
                }
                .frame(width: 68, height: 68)
                .padding(.bottom, 2)
                Text("Unlock \(deviceName)?")
                    .font(.title2.weight(.bold))
                    .foregroundStyle(Color.primary)
                Text("Remote unlock · \(ApprovalSheetView.timeLeft(left))")
                    .font(.subheadline.monospacedDigit())
                    .foregroundStyle(left < 15 ? Color.orange : Color.secondary)
            }
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
            .textCase(nil)
            .padding(.top, 4)
            .padding(.bottom, 18)
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(.isHeader)
        }
    }

    private var actions: some View {
        VStack(spacing: 10) {
            if let error {
                InlineError(message: error)
                    .padding(.horizontal, 4)
            }
            Button {
                decide(.allow)
            } label: {
                BusyLabel(busy: inFlight == .allow, busyAccessibilityLabel: "Verifying") {
                    Label("Unlock \(deviceName)", systemImage: Biometrics.symbol)
                }
            }
            .primaryAction()
            .disabled(!canAllow || submitting)

            Button(role: .destructive) {
                decide(.deny)
            } label: {
                BusyLabel("Deny", busy: inFlight == .deny, busyAccessibilityLabel: "Denying")
            }
            .secondaryAction()
            .foregroundStyle(.red)
            .disabled(submitting)
        }
    }

    private func decide(_ decision: Decision) {
        guard !submitting else { return }
        let allow = decision == .allow
        let unlock = current
        inFlight = decision
        error = nil
        Task {
            defer { inFlight = nil }
            do {
                try await model.decideRemoteUnlock(unlock, allow: allow)
                dismiss()
            } catch Biometrics.Failure.cancelled, Biometrics.Failure.interrupted {
            } catch {
                self.error = ErrorText.describe(error)
            }
        }
    }
}
