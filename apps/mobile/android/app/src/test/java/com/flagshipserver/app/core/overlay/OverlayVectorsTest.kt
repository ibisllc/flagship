// Runs packages/protocol/test-vectors/overlay read from disk, so a drift from the TS reference
// fails here (docs/overlay-network.md).

package com.flagshipserver.app.core.overlay

import com.flagshipserver.app.core.HexUtil
import com.flagshipserver.app.core.LanHint
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

class OverlayVectorsTest {
    private fun file(name: String): File {
        val rel = "packages/protocol/test-vectors/overlay/$name"
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        var hops = 0
        while (dir != null && hops < 14) {
            val f = File(dir, rel)
            if (f.isFile) return f
            dir = dir.parentFile
            hops++
        }
        fail("could not locate $rel")
        error("unreachable")
    }

    private fun load(name: String): JsonObject = Json.parseToJsonElement(file(name).readText()).jsonObject
    private fun JsonObject.s(k: String) = this[k]!!.jsonPrimitive.content
    private fun hex(b: ByteArray) = HexUtil.encode(b)

    @Test fun prefixAndDerivations() {
        val v = load("addresses.json")
        assertEquals(OverlayAddress.PREFIX, v.s("prefix"))
        for (d in v["derive"]!!.jsonArray.map { it.jsonObject }) {
            val role = OverlayAddress.Role.of(d.s("role"))!!
            val key = HexUtil.decode(d.s("publicKeyHex"))!!
            assertEquals(d.s("bytesHex"), hex(OverlayAddress.bytes(role, key)))
            assertEquals(d.s("address"), OverlayAddress.address(role, key))
        }
    }

    @Test fun formatAndParse() {
        val v = load("addresses.json")
        for (f in v["format"]!!.jsonArray.map { it.jsonObject }) {
            assertEquals(f.s("text"), OverlayAddress.format(HexUtil.decode(f.s("hex"))!!))
        }
        for (p in v["parse"]!!.jsonArray.map { it.jsonObject }) {
            val want = p["hex"].let { if (it == null || it is JsonNull) null else it.jsonPrimitive.content }
            assertEquals(p.s("text"), want, OverlayAddress.parse(p.s("text"))?.let(::hex))
        }
    }

    @Test fun checksAndLan() {
        val v = load("addresses.json")
        for (c in v["check"]!!.jsonArray.map { it.jsonObject }) {
            val got = OverlayAddress.check(c.s("address"), OverlayAddress.Role.of(c.s("role")), HexUtil.decode(c.s("publicKeyHex"))!!) ?: "ok"
            assertEquals(c.toString(), c.s("result"), got)
        }
        for (l in v["lan"]!!.jsonArray.map { it.jsonObject }) {
            assertEquals(l.s("address"), l["overlay"]!!.jsonPrimitive.boolean, OverlayAddress.isOverlay(l.s("address")))
            assertEquals(l.s("address"), l["lan"]!!.jsonPrimitive.boolean, LanHint.isLanAddress(l.s("address")))
        }
    }

    @Test fun picker() {
        for (c in load("paths.json")["cases"]!!.jsonArray.map { it.jsonObject }) {
            val paths = c["paths"]!!.jsonArray.map { it.jsonObject }.map { p ->
                PeerPathPicker.Path(
                    p.s("id"),
                    PeerPathKind.entries.first { it.wire == p.s("kind") },
                    PeerPathState.entries.first { it.wire == p.s("state") },
                )
            }
            val pol = c["policy"]!!.jsonObject
            val policy = PeerPathPicker.Policy(
                PeerTrust.entries.first { it.wire == pol.s("trust") },
                pol["strangerDirectOptIn"]?.jsonPrimitive?.boolean ?: false,
                pol["tryUnproven"]?.jsonPrimitive?.boolean ?: false,
            )
            val e = c["expect"]!!.jsonObject
            fun ids(k: String) = e[k]!!.jsonArray.map { it.jsonPrimitive.content }
            val want = PeerPathPicker.Pick(ids("use"), ids("probe"), e["refused"]!!.jsonArray.map { it.jsonObject.s("id") }, ids("skipped"))
            assertEquals(c.s("name"), want, PeerPathPicker.pick(paths, policy))
        }
    }
}
