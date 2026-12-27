import SwiftUI

/// Pending requests, in the tab bar's bottom accessory: who's asking in the
/// newest one, and the time it has left. With more than one, "+N" lists
/// them all, each opening its own sheet. The accessory is already glass, so
/// this is plain content; inline (tab bar minimized) it's one short line.
struct ApprovalBanner: View {
    /// Newest first; the banner shows the first.
    let approvals: [MobilePendingApproval]
    var remoteUnlocks: [MobilePendingRemoteUnlock] = []
    let open: (MobilePendingApproval) -> Void
    var openUnlock: (MobilePendingRemoteUnlock) -> Void = { _ in }
    @Environment(\.tabViewBottomAccessoryPlacement) private var placement

    private var totalCount: Int { remoteUnlocks.count + approvals.count }

    var body: some View {
        if let unlock = remoteUnlocks.first {
            HStack(spacing: 0) {
                newestUnlock(unlock)
                if totalCount > 1 { all }
            }
            .dynamicTypeSize(...DynamicTypeSize.xxLarge)
        } else if let approval = approvals.first {
            HStack(spacing: 0) {
                newest(approval)
                if totalCount > 1 { all }
            }
            .dynamicTypeSize(...DynamicTypeSize.xxLarge)
        }
    }

    /// The edges' padding sits inside the controls, so the whole bar is a target.
    private var inset: CGFloat { placement == .inline ? 12 : 16 }

    private func newestUnlock(_ unlock: MobilePendingRemoteUnlock) -> some View {
        let device = ApprovalDisplay.clean(unlock.targetDeviceName, limit: 80)
        let caller = ApprovalDisplay.clean(unlock.caller, limit: 64)
        return Button {
            openUnlock(unlock)
        } label: {
            HStack(spacing: 12) {
                Image(systemName: "lock.open.fill")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.tint)
                if placement == .inline {
                    Text(device)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                } else {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(device)
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(1)
                        Text("“\(caller)” · unlock code \(unlock.verifyCode)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
                if placement != .inline {
                    ExpiryCountdown(expires: unlock.expiresUnix) { left in
                        Text(ApprovalSheetView.timeLeft(left))
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(left < 15 ? AnyShapeStyle(.orange) : AnyShapeStyle(.secondary))
                    }
                }
            }
            .padding(.leading, inset)
            .padding(.trailing, totalCount > 1 ? 0 : inset)
            .frame(maxHeight: .infinity)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Unlock \(device), code \(unlock.verifyCode), requested by \(caller)")
        .accessibilityHint("Opens the unlock request")
    }

    private func newest(_ approval: MobilePendingApproval) -> some View {
        let device = ApprovalDisplay.clean(approval.originDeviceName, limit: 80)
        let caller = ApprovalDisplay.clean(approval.caller, limit: 64)
        let destination = ApprovalDisplay.clean(approval.destination, limit: 160)
        return Button {
            open(approval)
        } label: {
            HStack(spacing: 12) {
                Image(systemName: "key.horizontal.fill")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.tint)
                if placement == .inline {
                    Text(device)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                } else {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(device)
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(1)
                        Text("“\(caller)” · \(destination)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
                if placement != .inline {
                    ExpiryCountdown(expires: approval.expiresUnix) { left in
                        Text(ApprovalSheetView.timeLeft(left))
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(left < 15 ? AnyShapeStyle(.orange) : AnyShapeStyle(.secondary))
                    }
                }
            }
            .padding(.leading, inset)
            .padding(.trailing, totalCount > 1 ? 0 : inset)
            .frame(maxHeight: .infinity)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(ApprovalDisplay(approval).headline), requested by \(caller), destination \(destination)")
        .accessibilityHint("Opens the request")
    }

    /// Every pending request, newest first, by who asks and for which vault.
    private var all: some View {
        Menu {
            ForEach(remoteUnlocks, id: \.reqId) { unlock in
                Button {
                    openUnlock(unlock)
                } label: {
                    Text("Unlock \(ApprovalDisplay.clean(unlock.targetDeviceName, limit: 80))")
                    Text("Code \(unlock.verifyCode) · “\(ApprovalDisplay.clean(unlock.caller, limit: 64))”")
                }
            }
            ForEach(approvals, id: \.reqId) { request in
                Button {
                    open(request)
                } label: {
                    Text(ApprovalDisplay.clean(request.originDeviceName, limit: 80))
                    Text("\(ApprovalDisplay(request).subheadline) · “\(ApprovalDisplay.clean(request.caller, limit: 64))”")
                }
            }
        } label: {
            Text("+\(totalCount - 1)")
                .font(.subheadline.weight(.semibold).monospacedDigit())
                .foregroundStyle(.secondary)
                .padding(.leading, 12)
                .padding(.trailing, inset)
                .frame(minWidth: 44, maxHeight: .infinity, alignment: .trailing)
                .contentShape(Rectangle())
        }
        .accessibilityLabel("All \(totalCount) requests")
    }
}
