package com.flagshipserver.app.core

/**
 * The DNS records a custom domain needs, and how they differ from what the DNS
 * host holds (docs/app-sync-and-failover.md §6 and §6a). A line-for-line port of
 * packages/protocol/src/dnsPlan.ts and ownZones.ts: pure functions, no model, no
 * network. packages/protocol/test-vectors/dns-plan/vectors.json is the shared
 * reference (DnsPlanVectorsTest).
 *
 *   plan  the exact records: `www.<domain>` CNAME the app's main name; for the
 *         bare domain either nothing (the registrar forwards it) or the relay's
 *         A and AAAA; and `CAA 0 issue "letsencrypt.org"` when the caller says the
 *         domain has no CAA.
 *   diff  `create`, `update` and `conflict` lines against the records the DNS
 *         host reports. It never deletes.
 */
object DnsPlan {
    const val APEX_FORWARD = "forward"
    const val APEX_RELAY = "relay"
    const val CAA_LETSENCRYPT = "0 issue \"letsencrypt.org\""

    /** Flagship's own zones: never a user's custom domain. */
    val OWN_ZONES: List<String> = listOf("flagship.services", "flagshipserver.com", "voi.ci", "fshp.app", "fshp.tech")

    /** Problems, by the protocol's wire names. */
    object Problem {
        const val DOMAIN_INVALID = "domain-invalid"
        const val DOMAIN_STARTS_WITH_WWW = "domain-starts-with-www"
        const val DOMAIN_PUBLIC_SUFFIX = "domain-public-suffix"
        const val DOMAIN_OWN_ZONE = "domain-own-zone"
        const val TARGET_INVALID = "target-invalid"
        const val RELAY_ADDRESS_INVALID = "relay-address-invalid"
        const val RELAY_ADDRESSES_MISSING = "relay-addresses-missing"
    }

    object Reason {
        const val WWW_HAS_OTHER_RECORD = "www-has-other-record"
        const val WWW_CNAME_ELSEWHERE = "www-cname-elsewhere"
        const val APEX_ADDRESS_NOT_RELAY = "apex-address-not-relay"
        const val APEX_HAS_CNAME = "apex-has-cname"
        const val CAA_PRESENT = "caa-present"
    }

    /**
     * One record. [name] is a full lowercase name without the trailing dot. [id]
     * is the DNS host's, when it has one; [proxied] true when the host answers
     * with its own proxy (TLS would then end at the host, not the box).
     */
    data class Record(
        val type: String,
        val name: String,
        val content: String,
        val id: String? = null,
        val proxied: Boolean? = null,
    )

    data class Input(
        val domain: String,
        /** The app's main name, `<label>.<user>.<apex>`. */
        val appTarget: String,
        val relayIpv4: List<String>,
        val relayIpv6: List<String>,
        /** [APEX_FORWARD] or [APEX_RELAY]. */
        val apexMode: String,
        /** True only when the caller checked that the domain has no CAA record. */
        val domainHasNoCaa: Boolean? = null,
    )

    data class Plan(
        /** The domain in ASCII (punycode for an IDN). */
        val domain: String,
        val www: String,
        val apexMode: String,
        val records: List<Record>,
    )

    sealed interface Result {
        data class Ok(val plan: Plan) : Result
        data class Refused(val problem: String) : Result
    }

    data class Update(val from: Record, val to: Record)
    data class Conflict(val record: Record, val reason: String)
    data class Diff(val create: List<Record>, val update: List<Update>, val conflict: List<Conflict>) {
        val isEmpty: Boolean get() = create.isEmpty() && update.isEmpty() && conflict.isEmpty()
    }

    /** The same fixed part of the Public Suffix List as dnsPlan.ts MULTI_LABEL_PUBLIC_SUFFIXES. */
    val MULTI_LABEL_PUBLIC_SUFFIXES: List<String> = listOf(
        "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "org.uk", "plc.uk", "sch.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "geek.nz",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "gr.jp", "ad.jp", "ed.jp", "lg.jp",
        "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
        "com.hk", "net.hk", "org.hk", "edu.hk", "gov.hk",
        "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw",
        "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg",
        "com.my", "net.my", "org.my", "edu.my", "gov.my",
        "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in", "ac.in", "edu.in", "gov.in",
        "co.id", "or.id", "ac.id", "go.id", "web.id", "my.id",
        "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph",
        "co.th", "in.th", "ac.th", "go.th", "or.th",
        "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn",
        "com.pk", "net.pk", "org.pk", "edu.pk", "gov.pk",
        "com.br", "net.br", "org.br", "gov.br", "edu.br", "art.br", "blog.br", "eco.br", "app.br", "dev.br",
        "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar",
        "com.mx", "net.mx", "org.mx", "gob.mx", "edu.mx",
        "com.co", "net.co", "org.co", "gov.co", "edu.co",
        "com.pe", "net.pe", "org.pe", "gob.pe", "edu.pe",
        "com.ve", "net.ve", "org.ve", "gob.ve",
        "cl.cl",
        "co.za", "org.za", "net.za", "gov.za", "ac.za", "web.za",
        "com.ng", "net.ng", "org.ng", "gov.ng", "edu.ng",
        "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke",
        "com.gh", "org.gh", "gov.gh", "edu.gh",
        "co.ug", "or.ug", "ac.ug", "go.ug",
        "co.tz", "or.tz", "ac.tz", "go.tz",
        "com.eg", "net.eg", "org.eg", "gov.eg", "edu.eg",
        "co.ma", "net.ma", "org.ma", "gov.ma", "ac.ma",
        "com.cm", "net.cm", "co.cm", "gov.cm",
        "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "gen.tr", "biz.tr", "info.tr",
        "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il",
        "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa",
        "co.ae", "net.ae", "org.ae", "gov.ae", "ac.ae",
        "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua", "in.ua", "kiev.ua",
        "com.ru", "net.ru", "org.ru", "msk.ru", "spb.ru",
        "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl", "waw.pl", "biz.pl", "info.pl",
        "co.at", "or.at", "ac.at", "gv.at",
        "com.es", "nom.es", "org.es", "gob.es", "edu.es",
        "com.pt", "org.pt", "gov.pt", "edu.pt",
        "co.it", "gov.it", "edu.it",
        "com.gr", "net.gr", "org.gr", "gov.gr", "edu.gr",
        "com.cy", "net.cy", "org.cy", "gov.cy",
        "co.hu", "org.hu", "info.hu",
        "com.ro", "org.ro", "info.ro", "nom.ro",
        "co.rs", "org.rs", "edu.rs", "in.rs",
        "com.hr", "from.hr", "iz.hr",
        "co.no", "priv.no",
        "co.uz", "com.uz",
        "com.kz", "org.kz",
        "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app", "herokuapp.com",
        "fly.dev", "appspot.com", "blogspot.com", "cloudfront.net", "azurewebsites.net", "web.app", "firebaseapp.com",
        "duckdns.org", "no-ip.org", "dyndns.org", "ngrok.io", "ngrok.app", "onrender.com", "glitch.me",
    )

    private val PUBLIC_SUFFIX_SET = MULTI_LABEL_PUBLIC_SUFFIXES.toHashSet()
    private val LABEL = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    private val REFUSED_CHARS = Regex("[\\s/:@?#\\\\\\[\\]*%]")
    private val ALL_DIGITS = Regex("^[0-9]+$")
    // The WHATWG URL parser reads a host whose last label is a number (decimal or 0x hex) as IPv4.
    private val HEX_NUMBER = Regex("^0x[0-9a-f]*$")
    private val IPV4 = Regex("^(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$")

    fun isOwnZone(fqdn: String): Boolean {
        val f = fqdn.trim().lowercase().removeSuffix(".")
        return OWN_ZONES.any { z -> f == z || f.endsWith(".$z") }
    }

    /** The name in ASCII (punycode for an IDN), lowercase, no trailing dot; null when it isn't a hostname. */
    fun asciiHostname(input: String): String? {
        val raw = input.trim().removeSuffix(".")
        if (raw.isEmpty() || REFUSED_CHARS.containsMatchIn(raw)) return null
        var host = try {
            java.net.IDN.toASCII(raw.lowercase(), java.net.IDN.ALLOW_UNASSIGNED)
        } catch (_: IllegalArgumentException) {
            return null
        }
        host = host.lowercase().removeSuffix(".")
        if (host.isEmpty() || host.length > 253) return null
        val labels = host.split(".")
        if (labels.size < 2 || !labels.all { LABEL.matches(it) }) return null
        val last = labels.last()
        if (ALL_DIGITS.matches(last) || HEX_NUMBER.matches(last)) return null
        return host
    }

    /** True when [domain] (ASCII) is itself a public suffix, so it can't be one person's domain. */
    fun isPublicSuffix(domain: String): Boolean {
        val d = domain.lowercase().removeSuffix(".")
        return !d.contains('.') || d in PUBLIC_SUFFIX_SET
    }

    /** The domain the user typed, checked: its ASCII form, or why it can't be used. */
    fun normalizeCustomDomain(input: String): Pair<String?, String?> {
        val d = asciiHostname(input) ?: return null to Problem.DOMAIN_INVALID
        if (d.startsWith("www.")) return null to Problem.DOMAIN_STARTS_WITH_WWW
        if (isPublicSuffix(d)) return null to Problem.DOMAIN_PUBLIC_SUFFIX
        if (isOwnZone(d)) return null to Problem.DOMAIN_OWN_ZONE
        return d to null
    }

    fun canonicalIpv4(a: String): String? {
        val s = a.trim()
        return if (IPV4.matches(s)) s else null
    }

    /** An IPv6 address in its compressed lowercase form (RFC 5952, as the URL parser writes it), or null. */
    fun canonicalIpv6(a: String): String? {
        val s = a.trim()
        if (!s.contains(':') || s.any { !(it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.') }) return null
        val pieces = parseIpv6(s) ?: return null
        return serializeIpv6(pieces)
    }

    fun plan(input: Input): Result {
        val (domain, problem) = normalizeCustomDomain(input.domain)
        if (domain == null) return Result.Refused(problem!!)
        val target = asciiHostname(input.appTarget)
        if (target == null || target == domain || target.endsWith(".$domain")) return Result.Refused(Problem.TARGET_INVALID)
        val www = "www.$domain"
        val records = mutableListOf(Record("CNAME", www, target))
        if (input.apexMode == APEX_RELAY) {
            val v4 = input.relayIpv4.map(::canonicalIpv4)
            val v6 = input.relayIpv6.map(::canonicalIpv6)
            if (v4.any { it == null } || v6.any { it == null }) return Result.Refused(Problem.RELAY_ADDRESS_INVALID)
            if (v4.size + v6.size == 0) return Result.Refused(Problem.RELAY_ADDRESSES_MISSING)
            for (a in v4.filterNotNull().distinct()) records += Record("A", domain, a)
            for (a in v6.filterNotNull().distinct()) records += Record("AAAA", domain, a)
        } else if (input.apexMode != APEX_FORWARD) {
            return Result.Refused(Problem.DOMAIN_INVALID)
        }
        if (input.domainHasNoCaa == true) records += Record("CAA", domain, CAA_LETSENCRYPT)
        return Result.Ok(Plan(domain, www, input.apexMode, records))
    }

    private fun normName(n: String): String = n.trim().lowercase().removeSuffix(".")

    private val WS = Regex("\\s+")

    private fun normContent(type: String, c: String): String {
        val s = c.trim()
        return when (type) {
            "CNAME" -> s.lowercase().removeSuffix(".")
            "AAAA" -> canonicalIpv6(s) ?: s.lowercase()
            "CAA" -> s.replace(WS, " ").lowercase()
            else -> s
        }
    }

    /** The zone a Flagship name lives in: the name without its first label. */
    private fun zoneOf(name: String): String {
        val i = name.indexOf('.')
        return if (i == -1) name else name.substring(i + 1)
    }

    /**
     * Compare the plan with the records the DNS host reports. A `www` CNAME that
     * points into the same account zone as the plan's target is ours and becomes
     * an update, as does one of our records the host proxies; any other record at
     * `www`, an apex address that isn't the relay's (relay mode), an apex CNAME
     * (relay mode) or a CAA the plan didn't expect is a conflict. Records at other
     * names are never touched.
     */
    fun diff(plan: Plan, existing: List<Record>): Diff {
        val create = ArrayList<Record>()
        val update = ArrayList<Update>()
        val conflict = ArrayList<Conflict>()
        val domain = normName(plan.domain)
        val www = normName(plan.www)
        val ex = existing.map { it.copy(type = it.type.uppercase(), name = normName(it.name)) }
        val atWww = ex.filter { it.name == www }
        val atApex = ex.filter { it.name == domain }
        fun wanted(type: String, name: String) = plan.records.filter { it.type == type && it.name == name }

        for (want in wanted("CNAME", www)) {
            val target = normContent("CNAME", want.content)
            val zone = zoneOf(target)
            var satisfied = false
            for (r in atWww) {
                if (r.type != "CNAME") {
                    conflict += Conflict(r, Reason.WWW_HAS_OTHER_RECORD)
                    continue
                }
                val cur = normContent("CNAME", r.content)
                if (cur == target && r.proxied != true) {
                    satisfied = true
                } else if (cur == target || cur == zone || cur.endsWith(".$zone")) {
                    update += Update(r, want.copy(id = r.id ?: want.id))
                    satisfied = true
                } else {
                    conflict += Conflict(r, Reason.WWW_CNAME_ELSEWHERE)
                }
            }
            if (!satisfied) create += want
        }

        if (plan.apexMode == APEX_RELAY) {
            for (r in atApex) if (r.type == "CNAME") conflict += Conflict(r, Reason.APEX_HAS_CNAME)
            for (type in listOf("A", "AAAA")) {
                val want = wanted(type, domain)
                val relay = want.map { normContent(type, it.content) }.toSet()
                val have = HashSet<String>()
                for (r in atApex.filter { it.type == type }) {
                    val c = normContent(type, r.content)
                    if (c in relay && r.proxied == true) {
                        update += Update(r, Record(type, domain, c, id = r.id))
                        have += c
                    } else if (c in relay) {
                        have += c
                    } else {
                        conflict += Conflict(r, Reason.APEX_ADDRESS_NOT_RELAY)
                    }
                }
                for (r in want) if (normContent(type, r.content) !in have) create += r
            }
        }

        for (want in wanted("CAA", domain)) {
            val caa = atApex.filter { it.type == "CAA" }
            if (caa.any { normContent("CAA", it.content) == normContent("CAA", want.content) }) continue
            if (caa.isNotEmpty()) for (r in caa) conflict += Conflict(r, Reason.CAA_PRESENT)
            else create += want
        }
        return Diff(create, update, conflict)
    }

    // The WHATWG URL standard's IPv6 parser and serializer, which dnsPlan.ts reaches through `new URL`.
    private fun parseIpv6(input: String): IntArray? {
        val address = IntArray(8)
        var pieceIndex = 0
        var compress: Int? = null
        var p = 0
        val n = input.length
        fun c(at: Int = p): Char? = if (at < n) input[at] else null
        fun hex(ch: Char?): Int = when (ch) {
            null -> -1
            in '0'..'9' -> ch - '0'
            in 'a'..'f' -> ch - 'a' + 10
            in 'A'..'F' -> ch - 'A' + 10
            else -> -1
        }
        if (c() == ':') {
            if (c(p + 1) != ':') return null
            p += 2
            pieceIndex++
            compress = pieceIndex
        }
        while (c() != null) {
            if (pieceIndex == 8) return null
            if (c() == ':') {
                if (compress != null) return null
                p++
                pieceIndex++
                compress = pieceIndex
                continue
            }
            var value = 0
            var length = 0
            while (length < 4 && hex(c()) >= 0) {
                value = value * 0x10 + hex(c())
                p++
                length++
            }
            if (c() == '.') {
                if (length == 0) return null
                p -= length
                if (pieceIndex > 6) return null
                var numbersSeen = 0
                while (c() != null) {
                    var ipv4Piece: Int? = null
                    if (numbersSeen > 0) {
                        if (c() == '.' && numbersSeen < 4) p++ else return null
                    }
                    if (c()?.isAsciiDigit() != true) return null
                    while (c()?.isAsciiDigit() == true) {
                        val number = c()!! - '0'
                        ipv4Piece = when (ipv4Piece) {
                            null -> number
                            0 -> return null
                            else -> ipv4Piece * 10 + number
                        }
                        if (ipv4Piece > 255) return null
                        p++
                    }
                    address[pieceIndex] = address[pieceIndex] * 0x100 + ipv4Piece!!
                    numbersSeen++
                    if (numbersSeen == 2 || numbersSeen == 4) pieceIndex++
                }
                if (numbersSeen != 4) return null
                break
            } else if (c() == ':') {
                p++
                if (c() == null) return null
            } else if (c() != null) {
                return null
            }
            address[pieceIndex] = value
            pieceIndex++
        }
        if (compress != null) {
            var swaps = pieceIndex - compress
            pieceIndex = 7
            while (pieceIndex != 0 && swaps > 0) {
                val other = compress + swaps - 1
                val t = address[pieceIndex]
                address[pieceIndex] = address[other]
                address[other] = t
                pieceIndex--
                swaps--
            }
        } else if (pieceIndex != 8) {
            return null
        }
        return address
    }

    private fun Char.isAsciiDigit(): Boolean = this in '0'..'9'

    private fun serializeIpv6(address: IntArray): String {
        var compress = -1
        var bestLen = 1
        var i = 0
        while (i < 8) {
            if (address[i] == 0) {
                var j = i
                while (j < 8 && address[j] == 0) j++
                if (j - i > bestLen) {
                    bestLen = j - i
                    compress = i
                }
                i = j
            } else {
                i++
            }
        }
        val out = StringBuilder()
        var ignore0 = false
        for (pieceIndex in 0 until 8) {
            if (ignore0 && address[pieceIndex] == 0) continue
            if (ignore0) ignore0 = false
            if (compress == pieceIndex) {
                out.append(if (pieceIndex == 0) "::" else ":")
                ignore0 = true
                continue
            }
            out.append(Integer.toHexString(address[pieceIndex]))
            if (pieceIndex != 7) out.append(':')
        }
        return out.toString()
    }
}
