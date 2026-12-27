import UIKit

/// A UIKit background task that ends exactly once: when the work finishes or
/// when iOS says time is up.
@MainActor
final class BackgroundTask {
    /// Read in `deinit`, which runs off the main actor.
    nonisolated(unsafe) private var id: UIBackgroundTaskIdentifier = .invalid

    init(name: String) {
        id = UIApplication.shared.beginBackgroundTask(withName: name) { [weak self] in
            self?.end()
        }
    }

    /// Dropped without `end()`: end it anyway, so iOS never kills the app
    /// for a task left running.
    deinit {
        let task = id
        guard task != .invalid else { return }
        Task { @MainActor in UIApplication.shared.endBackgroundTask(task) }
    }

    func end() {
        let task = id
        guard task != .invalid else { return }
        id = .invalid
        UIApplication.shared.endBackgroundTask(task)
    }
}
