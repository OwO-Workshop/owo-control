// AppKit + SwiftUI entry point for OwO Control.app (dev.constdecimalserrno.owo-control).
// Zone B1: strictly zero-network runtime, handles owocontrol:// URL routing cleanly.
import AppKit
import SwiftUI

final class OwOControlAppDelegate: NSObject, NSApplicationDelegate {
    private var window: NSWindow?
    private let state = ControlAppState()

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.appearance = NSAppearance(named: .darkAqua)

        let rootView = OwOControlRootView(state: state)
        let hosting = NSHostingController(rootView: rootView)

        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 960, height: 640),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        win.title = "OwO Control"
        win.minSize = NSSize(width: 780, height: 520)
        win.backgroundColor = NSColor(srgbRed: 16.0 / 255.0, green: 17.0 / 255.0, blue: 19.0 / 255.0, alpha: 1.0)
        win.titlebarAppearsTransparent = true
        win.contentViewController = hosting
        win.center()
        win.makeKeyAndOrderFront(nil)
        self.window = win

        installMainMenu()
        NSApp.activate(ignoringOtherApps: true)
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls {
            state.handleIncomingURL(url)
        }
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    private func installMainMenu() {
        let mainMenu = NSMenu()
        let appItem = NSMenuItem()
        mainMenu.addItem(appItem)

        let appMenu = NSMenu()
        appMenu.addItem(
            withTitle: "Refresh Status",
            action: #selector(refreshAction),
            keyEquivalent: "r"
        )
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(
            withTitle: "Quit OwO Control",
            action: #selector(NSApplication.terminate(_:)),
            keyEquivalent: "q"
        )
        appItem.submenu = appMenu
        NSApp.mainMenu = mainMenu
    }

    @objc private func refreshAction() {
        state.refreshAll()
    }
}

@main
enum OwOControlEntry {
    private static let delegate = OwOControlAppDelegate()

    static func main() {
        let app = NSApplication.shared
        app.delegate = delegate
        app.run()
    }
}
