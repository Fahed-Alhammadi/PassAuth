import Foundation
import PassAuthKit
import XCTest

/// How permission statuses are read and remembered.
final class PermissionsTests: XCTestCase {
    func testMemoryIsSharedSettingsAndSurvivesOldFiles() throws {
        var s = Settings()
        s.permissions.localNetwork = .denied
        let back = try JSONDecoder().decode(Settings.self, from: JSONEncoder().encode(s))
        XCTAssertEqual(back.permissions, s.permissions)
        // Settings from before, junk values and what older versions kept fall back to the defaults.
        let old = try JSONDecoder().decode(Settings.self, from: Data(#"{"theme":"dark"}"#.utf8))
        XCTAssertEqual(old.permissions, PermissionMemory())
        XCTAssertEqual(old.theme, .dark)
        let junk = try JSONDecoder().decode(Settings.self, from: Data(#"{"permissions":{"introShown":"yes","localNetwork":"maybe","biometricOffered":true}}"#.utf8))
        XCTAssertNil(junk.permissions.localNetwork)
        XCTAssertEqual(junk.permissions, PermissionMemory())
    }

    func testBiometrics() {
        let f = PermissionRules.biometrics
        XCTAssertEqual(f(true, nil, true, false), .notAsked)
        XCTAssertEqual(f(true, nil, true, true), .allowed)
        // Face ID turned off for PassAuth.
        XCTAssertEqual(f(false, -6, true, true), .denied)
        XCTAssertEqual(f(false, -6, true, false), .denied)
        // Not enrolled / no passcode / no hardware.
        XCTAssertEqual(f(false, -7, true, false), .unavailable)
        XCTAssertEqual(f(false, -5, true, false), .unavailable)
        XCTAssertEqual(f(false, -6, false, false), .unavailable)
        // Locked out after failed attempts: the permission is unchanged.
        XCTAssertEqual(f(false, -8, true, true), .allowed)
        XCTAssertEqual(f(false, -8, true, false), .notAsked)
    }

    func testLocalNetwork() {
        let f = PermissionRules.localNetwork
        XCTAssertEqual(PermissionRules.probeEvent(dnsError: -65570, failed: false), .policyDenied)
        XCTAssertEqual(PermissionRules.probeEvent(dnsError: -65570, failed: true), .policyDenied)
        XCTAssertEqual(PermissionRules.probeEvent(dnsError: -65537, failed: false), .waiting)
        XCTAssertEqual(PermissionRules.probeEvent(dnsError: nil, failed: true), .failed)
        XCTAssertEqual(f([.ready, .policyDenied], true), .denied)
        XCTAssertEqual(f([.policyDenied], false), .denied)
        XCTAssertEqual(f([.ready], true), .allowed)
        // Ready while the prompt may still be up proves nothing.
        XCTAssertEqual(f([.ready], false), .unknown)
        XCTAssertEqual(f([.ready, .failed], true), .unknown)
        XCTAssertEqual(f([], true), .unknown)
    }
}
