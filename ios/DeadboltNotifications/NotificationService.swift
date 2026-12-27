import Foundation
import UserNotifications

final class NotificationService: UNNotificationServiceExtension {
    private let lock = NSLock()
    private var handler: ((UNNotificationContent) -> Void)?
    private var fallback: UNNotificationContent?

    override func didReceive(
        _ request: UNNotificationRequest,
        withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void
    ) {
        lock.lock()
        handler = contentHandler
        fallback = request.content
        lock.unlock()
        guard let payload = request.content.userInfo["deadbolt_preview"] as? [String: Any],
              let route = payload["routing_id"] as? String,
              let expires = payload["expires_unix"] as? UInt64,
              let envelope = payload["envelope"] as? String,
              let key = try? NotificationPreviewKeyStore.read(routingId: route),
              let preview = openNotificationPreview(
                  privateKey: key, routingId: route, expiresUnix: expires,
                  nowUnix: UInt64(Date().timeIntervalSince1970), envelope: envelope
              ),
              let content = request.content.mutableCopy() as? UNMutableNotificationContent
        else {
            finish(request.content)
            return
        }
        content.title = preview.title
        content.body = preview.body
        finish(content)
    }

    override func serviceExtensionTimeWillExpire() {
        lock.lock()
        let content = fallback
        lock.unlock()
        if let content { finish(content) }
    }

    private func finish(_ content: UNNotificationContent) {
        lock.lock()
        let deliver = handler
        handler = nil
        fallback = nil
        lock.unlock()
        deliver?(content)
    }
}
