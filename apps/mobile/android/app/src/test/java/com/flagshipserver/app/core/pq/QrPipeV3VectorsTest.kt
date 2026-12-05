package com.flagshipserver.app.core.pq

import com.flagshipserver.app.core.pq.PqVectors.h
import com.flagshipserver.app.core.pq.PqVectors.x
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

// The Kotlin reader of packages/protocol/test-vectors/qr-pipe-v3/vectors.json (pq-suites.md §34.1-§34.3).
class QrPipeV3VectorsTest {
    private val v = PqVectors.load("packages/protocol/test-vectors/qr-pipe-v3/vectors.json")

    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content

    private fun code(f: () -> Unit): String = try {
        f(); "ok"
    } catch (e: QrPipeException) {
        e.code
    }

    private fun keysJson(k: QrPipeV3.Keys): Map<String, String> = mapOf("T" to x(k.t), "kDS" to x(k.kDS), "kSD" to x(k.kSD), "sas" to k.sas)

    @Test
    fun everyCase() {
        val cases = v["cases"]!!.jsonArray.map { it.jsonObject }
        assertTrue(cases.size > 25)
        for (c in cases) {
            val name = c.s("name")
            val expect = c.s("expect")
            val i = c["input"]!!.jsonObject
            val out = c["output"]?.jsonObject
            when (c.s("kind")) {
                "commit" -> {
                    assertEquals(name, out!!.s("commit"), x(QrPipeV3.commit(i.s("channel"), h(i.s("ekPub")))))
                    assertEquals(name, out.s("url"), QrPipeV3.url(i.s("apex"), i.s("path"), QrPipeV3.Qr(i.s("channel"), h(i.s("sid")), h(out.s("commit")))))
                }
                "parse" -> {
                    var q: QrPipeV3.Qr? = null
                    assertEquals(name, expect, code { q = QrPipeV3.parse(i.s("link")) })
                    q?.let { assertEquals(name, mapOf("channel" to out!!.s("channel"), "sid" to out.s("sid"), "commit" to out.s("commit")), mapOf("channel" to it.channel, "sid" to x(it.sid), "commit" to x(it.commit))) }
                }
                "session" -> {
                    val o = out!!
                    val d = QrDisplayer(i.s("channel"), h(i.s("ekSeed")), h(i.s("sid")))
                    assertEquals(name, o["reveal"], d.reveal())
                    val (encap, sk) = QrPipeV3.scannerAccept(QrPipeV3.parse(i.s("qr")), o["reveal"]!!, h(i.s("eseed")))
                    assertEquals(name, o["encap"], encap)
                    val kd = d.acceptEncap(encap)
                    val want = mapOf("T" to o.s("T"), "kDS" to o.s("kDS"), "kSD" to o.s("kSD"), "sas" to o.s("sas"))
                    assertEquals(name, want, keysJson(kd))
                    assertEquals(name, want, keysJson(sk))
                    val k2 = QrPipeV3.keys(i.s("channel"), h(i.s("sid")), d.ekPub, QrPipeV3.unb64u(o["encap"]!!.jsonObject["ct"]), h(o.s("ss")))
                    assertEquals(name, o.s("T"), x(k2.t))
                    val dc = QrSecureChannel(kd, "displayer")
                    val sc = QrSecureChannel(sk, "scanner")
                    for (me in o["messages"]!!.jsonArray) {
                        val msg = me.jsonObject
                        val fromD = msg.s("from") == "D"
                        assertEquals(name, msg["frame"], (if (fromD) dc else sc).seal(msg["object"]!!.jsonObject))
                        assertEquals(name, msg["object"], (if (fromD) sc else dc).open(msg["frame"]!!))
                    }
                }
                "reveal" -> assertEquals(name, expect, code { QrPipeV3.scannerAccept(QrPipeV3.parse(i.s("qr")), i["reveal"]!!) })
                "substitution" -> {
                    val o = out!!
                    val q = QrPipeV3.parse(i.s("qr"))
                    val d = QrDisplayer(q.channel, h(i.s("ekSeed")), q.sid)
                    val (sEncap, sKeys) = QrPipeV3.scannerAccept(q, d.reveal(), h(i.s("scannerEseed")))
                    val (rEncap, _) = QrPipeV3.scannerAccept(q, d.reveal(), h(i.s("relayEseed")))
                    assertEquals(name, o["scannerEncap"], sEncap)
                    assertEquals(name, o["relayEncap"], rEncap)
                    val kd = d.acceptEncap(rEncap)
                    assertEquals(name, o.s("sasDisplayer"), kd.sas)
                    assertEquals(name, o.s("sasScanner"), sKeys.sas)
                    assertNotEquals(name, kd.sas, sKeys.sas)
                }
                "open" -> {
                    val sess = cases.first { it.s("name") == i.s("session") }["output"]!!.jsonObject
                    val ch = QrSecureChannel(QrPipeV3.Keys(h(sess.s("T")), h(sess.s("kDS")), h(sess.s("kSD")), sess.s("sas")), i.s("role"))
                    var got = "ok"
                    for (f in i["frames"]!!.jsonArray) {
                        got = code { ch.open(f) }
                        if (got != "ok") break
                    }
                    assertEquals(name, expect, got)
                }
                "rule" -> assertEquals(name, expect, runRule(i.s("rule"), cases, v["now"]!!.jsonPrimitive.content.toLong()))
                "counter" -> {
                    val n = i.s("counter").toULong()
                    assertEquals(name, expect, code { QrSecureChannel.nonce(n) })
                    if (expect == "ok") assertEquals(name, out!!.s("nonce"), x(QrSecureChannel.nonce(n)))
                }
                else -> error("unknown kind ${c.s("kind")}")
            }
        }
    }

    /** The §34.3 R2 session rules, replayed by name from the session-enrol inputs (QR shown and scanned at `now`). */
    private fun runRule(rule: String, cases: List<JsonObject>, now: Long): String {
        val sess = cases.first { it.s("name") == "session-enrol" }
        val si = sess["input"]!!.jsonObject
        val ekSeed = h(si.s("ekSeed"))
        val eseed = h(si.s("eseed"))
        val qr = QrPipeV3.parse(si.s("qr"))
        val firstFromS = sess["output"]!!.jsonObject["messages"]!!.jsonArray.map { it.jsonObject }.first { it.s("from") == "S" }["frame"]!!
        val ms = QrPipeV3.SESSION_MS
        fun live(): Triple<QrDisplayer, QrScanner, Pair<JsonObject, QrPipeV3.Keys>> {
            val d = QrDisplayer("enrol", ekSeed, qr.sid, now)
            val sc = QrScanner(d.qr, now)
            return Triple(d, sc, sc.accept(d.reveal(), now, eseed))
        }
        fun channel(): QrSecureChannel {
            val (d, _, s) = live()
            return QrSecureChannel(d.acceptEncap(s.first, now), "displayer") { now }
        }
        return code {
            when (rule) {
                "rule-encap-at-deadline" -> live().let { (d, _, s) -> d.acceptEncap(s.first, now + ms) }
                "rule-encap-after-deadline" -> live().let { (d, _, s) -> d.acceptEncap(s.first, now + ms + 1) }
                "rule-scan-after-deadline" -> {
                    val d = QrDisplayer("enrol", ekSeed, qr.sid, now)
                    QrScanner(d.qr, now).accept(d.reveal(), now + ms + 1, eseed)
                }
                "rule-second-scan" -> live().let { (d, sc, _) -> sc.accept(d.reveal(), now, eseed) }
                "rule-scan-after-mismatch" -> {
                    val d = QrDisplayer("enrol", ekSeed, qr.sid, now)
                    val other = QrDisplayer("enrol", null, qr.sid, now)
                    val sc = QrScanner(d.qr, now)
                    assertEquals("qr-commit-mismatch", code { sc.accept(other.reveal(), now, eseed) })
                    sc.accept(d.reveal(), now, eseed)
                }
                "rule-encap-abort" -> {
                    val (d, _, s) = live()
                    assertEquals("session-closed", code { d.acceptEncap(QrPipeV3.ABORT_FRAME, now) })
                    d.acceptEncap(s.first, now)
                }
                "rule-channel-abort" -> {
                    val dc = channel()
                    assertEquals("session-closed", code { dc.open(QrPipeV3.ABORT_FRAME) })
                    dc.open(firstFromS)
                }
                "rule-after-failed-frame" -> {
                    val dc = channel()
                    val c = QrPipeV3.unb64u(firstFromS.jsonObject["c"])
                    c[3] = (c[3].toInt() xor 1).toByte()
                    assertEquals("decrypt-failed", code { dc.open(JsonObject(mapOf("t" to JsonPrimitive("box"), "c" to JsonPrimitive(QrPipeV3.b64u(c))))) })
                    dc.open(firstFromS)
                }
                "rule-local-abort" -> {
                    val dc = channel()
                    dc.abort()
                    dc.seal(JsonObject(mapOf("t" to JsonPrimitive("hello"), "n" to JsonPrimitive(1))))
                }
                "rule-second-channel" -> {
                    val (d, _, s) = live()
                    val k = d.acceptEncap(s.first, now)
                    QrSecureChannel(k, "displayer")
                    QrSecureChannel(k, "displayer")
                }
                "rule-channel-after-deadline" -> {
                    val (_, _, s) = live()
                    QrSecureChannel(s.second, "scanner") { now + ms + 1 }.seal(JsonObject(mapOf("t" to JsonPrimitive("hello"), "n" to JsonPrimitive(1))))
                }
                else -> throw QrPipeException("unknown-rule", rule)
            }
        }
    }

    @Test
    fun sasGatedFrameAndCloseErasesKeys() {
        val d = QrDisplayer("enrol")
        val (encap, _) = QrPipeV3.scannerAccept(d.qr, d.reveal())
        val k = d.acceptEncap(encap)
        val dc = QrSecureChannel(k, "displayer")
        val x = JsonObject(mapOf("t" to JsonPrimitive("x")))
        assertEquals("sas-unconfirmed", code { dc.seal(x, afterSas = true) })
        dc.confirmSas()
        assertEquals(JsonPrimitive("box"), dc.seal(x, afterSas = true)["t"])
        dc.close()
        assertTrue(k.kDS.all { it == 0.toByte() } && k.kSD.all { it == 0.toByte() })
    }

    @Test
    fun displayerKeyDecapsulatesOnce() {
        val d = QrDisplayer("enrol")
        val (encap, keys) = QrPipeV3.scannerAccept(d.qr, d.reveal())
        assertEquals(keys.sas, d.acceptEncap(encap).sas)
        assertEquals("decrypt-failed", code { d.acceptEncap(encap) })
    }

    @Test
    fun stringFramesParse() {
        val d = QrDisplayer("remote")
        val reveal: JsonElement = JsonPrimitive(d.reveal().toString())
        val (encap, keys) = QrPipeV3.scannerAccept(d.qr, reveal)
        assertEquals(keys.sas, d.acceptEncap(JsonPrimitive(encap.toString())).sas)
    }
}
