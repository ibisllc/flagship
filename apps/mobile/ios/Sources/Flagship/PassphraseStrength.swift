import Foundation

/// Is a passphrase easy to guess? Advice only, never a gate: the owner decides what locks their own backup, so a weak
/// passphrase is warned about and then allowed. Runs on this device; nothing about the passphrase leaves it. Same rules
/// and reason codes as the webapp (`lib/passphraseStrength.js`) and Android; shared vectors
/// `packages/protocol/test-vectors/passphrase-strength.json`.
public enum PassphraseStrength {
    public struct Assessment: Equatable {
        public let weak: Bool
        public let reasons: [String]
    }

    static let commonWords = "password pass passwd passphrase letmein welcome login admin administrator root user guest master secret qwerty qwertyuiop qwertz azerty asdf asdfgh asdfghjkl zxcvbn zxcvbnm qazwsx 1qaz2wsx iloveyou loveyou monkey dragon football baseball basketball soccer hockey batman superman spiderman starwars pokemon sunshine princess shadow michael jordan ashley jessica daniel thomas charlie hunter killer tigger trustno1 abc abcd abcde abcdef abcdefg abcdefgh abc123 test testing tester demo sample changeme default flagship flagshipserver flagshipserver1 computer internet freedom whatever nothing everything summer winter spring autumn january february march april june july august september october november december google apple iphone android samsung facebook twitter youtube netflix amazon microsoft windows linux mustang ferrari porsche corvette harley liverpool arsenal chelsea barcelona madrid yankees lakers cowboys cheese chocolate coffee cookie banana pepper ginger butter hello hellohello helloworld goodbye thanks mypassword mypass newpassword password1 passw0rd p4ssw0rd pa55word pa55w0rd contraseña motdepasse passwort love lover family friend friends forever angel angels heaven freedom money lucky happy smile pretty naruto goku pikachu mario zelda minecraft fortnite roblox anime"
    private static let common = Set(commonWords.split(separator: " ").map(String.init))
    private static let leet: [Character: Character] = ["@": "a", "4": "a", "8": "b", "3": "e", "6": "g", "1": "l", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t", "+": "t"]
    private static let keyboardRows = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "qazwsxedcrfvtgbyhnujmikolp"]
    private static let trimmable = Set("0123456789!?.#*_- ")

    public static func assess(_ passphrase: String) -> Assessment {
        let p = passphrase
        let units = Array(p.utf16)
        var reasons: [String] = []
        if units.isEmpty { return Assessment(weak: false, reasons: reasons) }

        let repeated = isRepeatedUnit(units)
        if repeated { reasons.append("repeated") }
        if units.count < 16 && Set(p.unicodeScalars).count <= 3 && !repeated { reasons.append("few-characters") }
        if sequentialShare(units) >= 0.7 { reasons.append("sequence") }
        if onKeyboardRow(p) { reasons.append("keyboard") }
        if normalized(p).contains(where: { n in
            common.contains(n) || (!n.isEmpty && isRepeatedUnit(Array(n.utf16)) && common.contains(String(n.prefix(n.count / 2))))
        }) { reasons.append("common") }
        if p.unicodeScalars.allSatisfy({ $0.value >= 48 && $0.value <= 57 }) && units.count < 14 && reasons.isEmpty {
            reasons.append("digits-only")
        }
        if units.count < 10 && classCount(p) <= 1 && reasons.isEmpty { reasons.append("short-and-simple") }
        return Assessment(weak: !reasons.isEmpty, reasons: reasons)
    }

    private static func normalized(_ p: String) -> [String] {
        var chars = Array(p.lowercased())
        while let f = chars.first, trimmable.contains(f) { chars.removeFirst() }
        while let l = chars.last, trimmable.contains(l) { chars.removeLast() }
        let trimmed = String(chars)
        let unleeted = String(chars.map { leet[$0] ?? $0 })
        return [trimmed, unleeted, String(unleeted.filter { !"-_. ".contains($0) })]
    }

    private static func isRepeatedUnit(_ s: [UInt16]) -> Bool {
        if s.count < 2 { return false }
        for u in 1...(s.count / 2) where s.count % u == 0 {
            let unit = Array(s[0..<u])
            if (0..<(s.count / u)).allSatisfy({ i in Array(s[(i * u)..<((i + 1) * u)]) == unit }) { return true }
        }
        return false
    }

    private static func sequentialShare(_ s: [UInt16]) -> Double {
        if s.count < 4 { return 0 }
        let pairs = s.count - 1
        var steps = 0
        for i in 0..<pairs {
            let d = Int(s[i + 1]) - Int(s[i])
            if d == 1 || d == -1 { steps += 1 }
        }
        return Double(steps) / Double(pairs)
    }

    private static func onKeyboardRow(_ p: String) -> Bool {
        let lower = p.lowercased()
        if lower.utf16.count < 4 { return false }
        return keyboardRows.contains { row in row.contains(lower) || String(row.reversed()).contains(lower) }
    }

    private static func classCount(_ p: String) -> Int {
        var n = 0
        if p.unicodeScalars.contains(where: { $0.value >= 97 && $0.value <= 122 }) { n += 1 }
        if p.unicodeScalars.contains(where: { $0.value >= 65 && $0.value <= 90 }) { n += 1 }
        if p.unicodeScalars.contains(where: { $0.value >= 48 && $0.value <= 57 }) { n += 1 }
        if p.unicodeScalars.contains(where: { !($0.value >= 97 && $0.value <= 122) && !($0.value >= 65 && $0.value <= 90) && !($0.value >= 48 && $0.value <= 57) }) { n += 1 }
        return n
    }
}
