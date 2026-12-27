import UIKit
import UserNotifications

/// UIKit's side of the app: the scene delegate that receives Home Screen
/// quick actions, the APNs token, and approval notifications.
final class DeadboltAppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(
        _ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        // Before launch finishes, or a tap that launched the app is lost.
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.setNotificationCategories([ApprovalNotification.category])
        PushRegistrar.shared.didLaunch()
        return true
    }

    func application(
        _ application: UIApplication, configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let configuration = UISceneConfiguration(name: nil, sessionRole: connectingSceneSession.role)
        configuration.delegateClass = QuickActionSceneDelegate.self
        return configuration
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        PushRegistrar.shared.didRegister(token: deviceToken)
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        PushRegistrar.shared.didFailToRegister(error)
    }

    /// In the foreground: unlocked, the request opens as a sheet on its own,
    /// so there's no banner; locked, the banner says why to unlock.
    /// Uses the completion-handler delegate form and hops to `MainActor` so
    /// UIKit's completion handler is always invoked on the main thread (the
    /// `nonisolated async` bridge resumes UIKit's block on a cooperative pool
    /// thread and triggers UIKit's main-thread assertion on push tap).
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping @Sendable (UNNotificationPresentationOptions) -> Void
    ) {
        let category = notification.request.content.categoryIdentifier
        Task { @MainActor in
            guard category == ApprovalNotification.categoryId else {
                completionHandler([])
                return
            }
            completionHandler(Self.arrived())
        }
    }

    /// The tap, or Review: open, unlock, then fetch the signed requests.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping @Sendable () -> Void
    ) {
        let category = response.notification.request.content.categoryIdentifier
        let action = response.actionIdentifier
        Task { @MainActor in
            if category == ApprovalNotification.categoryId,
               action == UNNotificationDefaultActionIdentifier || action == ApprovalNotification.reviewAction
            {
                Self.review()
            }
            completionHandler()
        }
    }

    @MainActor private static func arrived() -> UNNotificationPresentationOptions {
        let unlocked = PushRegistrar.shared.isUnlocked
        SystemActionInbox.deliver(.reviewApprovals)
        return unlocked ? [] : [.banner, .list, .sound]
    }

    @MainActor private static func review() {
        SystemActionInbox.deliver(.reviewApprovals)
    }
}

/// The relay's push: `{"aps":{"alert":"A device is asking for a secret",
/// "category":"DEADBOLT_APPROVAL"}}`. An encrypted preview can be opened by the
/// notification extension; this generic text remains when it cannot.
enum ApprovalNotification {
    static let categoryId = "DEADBOLT_APPROVAL"
    static let reviewAction = "DEADBOLT_REVIEW"

    static var category: UNNotificationCategory {
        UNNotificationCategory(
            identifier: categoryId,
            actions: [UNNotificationAction(identifier: reviewAction, title: "Review", options: [.foreground])],
            intentIdentifiers: []
        )
    }
}
