import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    excludeDocumentsFromBackup()
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
  }

  /// Keeps the Documents directory, and everything ever put in it, out of iCloud and computer
  /// backups, and with them out of a transfer to a new iPhone; the iOS side of what the Android
  /// manifest does for the whole app.
  ///
  /// The wallet's database lives there: sqflite's `getDatabasesPath()`, which the app hands to
  /// Rust, is Documents on iOS. Move the database elsewhere and this must follow it. The wallet
  /// moves to a new device only through its recovery phrase: a restored database would arrive
  /// without the keychain items it belongs with, which never leave this device.
  ///
  /// Runs before the Flutter engine, so before the database is ever opened. A failure is only
  /// logged: at worst the database reaches a backup, and a restore of it lands in states the app
  /// already handles, so it is no reason to keep the app from starting.
  private func excludeDocumentsFromBackup() {
    do {
      var documents = try FileManager.default.url(
        for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
      var values = URLResourceValues()
      values.isExcludedFromBackup = true
      try documents.setResourceValues(values)
    } catch {
      NSLog("Failed to exclude Documents from backup: %@", error.localizedDescription)
    }
  }
}
