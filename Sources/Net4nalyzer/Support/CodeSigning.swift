import Foundation
import Security

/// Who signed an executable. Malware and tampered binaries are often unsigned or fail validation.
enum SigningStatus: Equatable, Hashable {
    case apple
    case developer(team: String?, name: String?)
    /// Signed without an identity (ad-hoc or linker-signed). Normal for self-built tools and Homebrew.
    case adHoc
    case unsigned
    case invalid
    case unknown

    var label: String {
        switch self {
        case .apple: "Apple"
        case .developer(let team, let name): name ?? team.map { "開発元 \($0)" } ?? "開発元署名"
        case .adHoc: "アドホック署名"
        case .unsigned: "署名なし"
        case .invalid: "署名が無効"
        case .unknown: "—"
        }
    }

    var isTrustworthy: Bool {
        switch self {
        case .apple, .developer: true
        default: false
        }
    }

    /// For sorting: worst first.
    var rank: Int {
        switch self {
        case .invalid: 0
        case .unsigned: 1
        case .adHoc: 2
        case .unknown: 3
        case .developer: 4
        case .apple: 5
        }
    }
}

enum CodeSigning {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var cache: [String: SigningStatus] = [:]

    static func path(pid: Int) -> String? {
        var buf = [CChar](repeating: 0, count: 4096)
        guard pid > 0, proc_pidpath(Int32(pid), &buf, UInt32(buf.count)) > 0 else { return nil }
        return String(cString: buf)
    }

    /// Checks the code signature of the file at `path`. Results are cached per path.
    static func status(path: String) -> SigningStatus {
        lock.lock()
        if let hit = cache[path] { lock.unlock(); return hit }
        lock.unlock()
        let result = evaluate(path)
        lock.lock()
        cache[path] = result
        lock.unlock()
        return result
    }

    private static func evaluate(_ path: String) -> SigningStatus {
        // Validate the enclosing bundle when the executable lives in one.
        var url = URL(fileURLWithPath: path)
        if let range = path.range(of: ".app/Contents/MacOS/") {
            url = URL(fileURLWithPath: String(path[..<range.lowerBound]) + ".app")
        }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else { return .unknown }

        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dict = info as? [String: Any] else { return .unknown }
        if dict[kSecCodeInfoIdentifier as String] == nil { return .unsigned }

        let check = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSBasicValidateOnly), nil)
        if check == errSecCSUnsigned { return .unsigned }
        if check != errSecSuccess { return .invalid }

        var requirement: SecRequirement?
        if SecRequirementCreateWithString("anchor apple" as CFString, [], &requirement) == errSecSuccess, let requirement,
           SecStaticCodeCheckValidity(code, [], requirement) == errSecSuccess {
            return .apple
        }
        let team = dict[kSecCodeInfoTeamIdentifier as String] as? String
        let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate]
        guard let leaf = certs?.first else { return .adHoc }
        var name: CFString?
        SecCertificateCopyCommonName(leaf, &name)
        // "Developer ID Application: Example Inc. (ABCDE12345)" → "Example Inc."
        var display = name as String?
        if let d = display, let colon = d.firstIndex(of: ":") {
            display = d[d.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if let paren = display?.range(of: " (", options: .backwards) { display = String(display![..<paren.lowerBound]) }
        }
        return .developer(team: team, name: display)
    }
}
