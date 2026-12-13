package com.flagshipserver.app.core

/**
 * Is a passphrase easy to guess? Advice only, never a gate: the owner decides what locks their own backup, so a weak
 * passphrase is warned about and then allowed. Runs on this device; nothing about the passphrase leaves it. Same rules
 * and reason codes as the webapp (lib/passphraseStrength.js) and iOS; shared vectors
 * packages/protocol/test-vectors/passphrase-strength.json.
 */
object PassphraseStrength {
    data class Assessment(val weak: Boolean, val reasons: List<String>)

    internal const val COMMON_WORDS = "password pass passwd passphrase letmein welcome login admin administrator root user guest master secret qwerty qwertyuiop qwertz azerty asdf asdfgh asdfghjkl zxcvbn zxcvbnm qazwsx 1qaz2wsx iloveyou loveyou monkey dragon football baseball basketball soccer hockey batman superman spiderman starwars pokemon sunshine princess shadow michael jordan ashley jessica daniel thomas charlie hunter killer tigger trustno1 abc abcd abcde abcdef abcdefg abcdefgh abc123 test testing tester demo sample changeme default flagship flagshipserver flagshipserver1 computer internet freedom whatever nothing everything summer winter spring autumn january february march april june july august september october november december google apple iphone android samsung facebook twitter youtube netflix amazon microsoft windows linux mustang ferrari porsche corvette harley liverpool arsenal chelsea barcelona madrid yankees lakers cowboys cheese chocolate coffee cookie banana pepper ginger butter hello hellohello helloworld goodbye thanks mypassword mypass newpassword password1 passw0rd p4ssw0rd pa55word pa55w0rd contraseña motdepasse passwort love lover family friend friends forever angel angels heaven freedom money lucky happy smile pretty naruto goku pikachu mario zelda minecraft fortnite roblox anime"
    private val common: Set<String> = COMMON_WORDS.split(" ").toSet()
    private val leet = mapOf('@' to 'a', '4' to 'a', '8' to 'b', '3' to 'e', '6' to 'g', '1' to 'l', '!' to 'i', '0' to 'o', '$' to 's', '5' to 's', '7' to 't', '+' to 't')
    private val keyboardRows = listOf("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "qazwsxedcrfvtgbyhnujmikolp")
    private const val TRIMMABLE = "0123456789!?.#*_- "

    fun assess(passphrase: String): Assessment {
        val p = passphrase
        if (p.isEmpty()) return Assessment(false, emptyList())
        val reasons = mutableListOf<String>()

        val repeated = isRepeatedUnit(p)
        if (repeated) reasons += "repeated"
        if (p.length < 16 && p.codePoints().distinct().count() <= 3 && !repeated) reasons += "few-characters"
        if (sequentialShare(p) >= 0.7) reasons += "sequence"
        if (onKeyboardRow(p)) reasons += "keyboard"
        if (normalized(p).any { n -> n in common || (n.isNotEmpty() && isRepeatedUnit(n) && n.substring(0, n.length / 2) in common) }) reasons += "common"
        if (p.all { it in '0'..'9' } && p.length < 14 && reasons.isEmpty()) reasons += "digits-only"
        if (p.length < 10 && classCount(p) <= 1 && reasons.isEmpty()) reasons += "short-and-simple"
        return Assessment(reasons.isNotEmpty(), reasons)
    }

    private fun normalized(p: String): List<String> {
        val trimmed = p.lowercase().trim { it in TRIMMABLE }
        val unleeted = trimmed.map { leet[it] ?: it }.joinToString("")
        return listOf(trimmed, unleeted, unleeted.filter { it !in "-_. " })
    }

    private fun isRepeatedUnit(s: String): Boolean {
        if (s.length < 2) return false
        for (u in 1..s.length / 2) {
            if (s.length % u == 0 && s.substring(0, u).repeat(s.length / u) == s) return true
        }
        return false
    }

    private fun sequentialShare(s: String): Double {
        if (s.length < 4) return 0.0
        val pairs = s.length - 1
        var steps = 0
        for (i in 0 until pairs) {
            val d = s[i + 1].code - s[i].code
            if (d == 1 || d == -1) steps++
        }
        return steps.toDouble() / pairs
    }

    private fun onKeyboardRow(p: String): Boolean {
        val lower = p.lowercase()
        if (lower.length < 4) return false
        return keyboardRows.any { row -> row.contains(lower) || row.reversed().contains(lower) }
    }

    private fun classCount(p: String): Int {
        var n = 0
        if (p.any { it in 'a'..'z' }) n++
        if (p.any { it in 'A'..'Z' }) n++
        if (p.any { it in '0'..'9' }) n++
        if (p.any { it !in 'a'..'z' && it !in 'A'..'Z' && it !in '0'..'9' }) n++
        return n
    }
}
