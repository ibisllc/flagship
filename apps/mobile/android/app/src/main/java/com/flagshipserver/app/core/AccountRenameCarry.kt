// What `.com`'s rename drops or leaves signed over the old names, read before the rename while the old name still
// opens it, and kept in the pending record so a resume after a crash can sign it again
// (docs/naming-recovery-and-name-change.md §5). Same rules as the webapp's lib/chooseName.js `carryOf` /
// `carriedOrders` and iOS AccountRenameCarry.swift.

package com.flagshipserver.app.core

import com.flagshipserver.app.api.AccountServingResponse
import com.flagshipserver.app.api.DirectAccountState
import com.flagshipserver.app.api.ServingView
import kotlinx.serialization.Serializable
import java.security.MessageDigest

@Serializable
data class AccountRenameCarry(
    val policies: List<Policy> = emptyList(),
    val access: List<Access> = emptyList(),
    val names: List<Name> = emptyList(),
    /** The direct names' apex as `.com` served it (null: the default). */
    val directApex: String? = null,
    /** The server order this device held (STKs, leader first): `.com` drops it with the rename. */
    val serverOrder: List<String> = emptyList(),
) {
    /** One server's serving setting as `.com` served it under the old name. */
    @Serializable
    data class Policy(val serverDomain: String, val box: String, val regGen: Long, val policyGen: Long, val grace: String, val onLapse: String)

    /** A server with direct access on. */
    @Serializable
    data class Access(val serverDomain: String, val addresses: List<String>, val prefixes: List<String>, val port: Int)

    /** A derived direct name (`<slug>--<old>.<apex>`) that is on. */
    @Serializable
    data class Name(val name: String, val serverDomain: String, val addresses: List<String>, val caa: String)

    /** What to sign again under the new name (policies keep the old generation: the editor signs one up). */
    data class Orders(
        val policies: List<Pair<String, ServingView>>,
        val access: List<DirectAccess.Order>,
        val names: List<DirectName.Order>,
    )

    fun orders(old: String, new: String, apex: String, now: Long): Orders {
        val p = policies.mapNotNull { x ->
            val d = AccountRenamed.renamedServerDomain(x.serverDomain, old, new, apex) ?: return@mapNotNull null
            val scope = boxScopeSha256(d, new) ?: return@mapNotNull null
            d to ServingView(grace = x.grace, onLapse = x.onLapse, until = null, policyGen = x.policyGen, regGen = x.regGen, scopeSha256 = scope, boxPub = x.box)
        }
        val a = access.mapNotNull { s ->
            val d = AccountRenamed.renamedServerDomain(s.serverDomain, old, new, apex) ?: return@mapNotNull null
            DirectAccess.Order(d, true, s.addresses, s.prefixes, s.port, now)
        }
        val n = names.mapNotNull { x ->
            val d = AccountRenamed.renamedServerDomain(x.serverDomain, old, new, apex) ?: return@mapNotNull null
            val name = renamedDirectName(x.name, old, new) ?: return@mapNotNull null
            DirectName.Order(name, d, true, x.addresses, x.caa, now)
        }
        return Orders(p, a, n)
    }

    companion object {
        /** The records to carry, from `.com`'s serving and direct-access reads under the old name. */
        fun of(serving: AccountServingResponse?, direct: DirectAccountState?, serverOrder: List<String>): AccountRenameCarry {
            val policies = serving?.servers.orEmpty().mapNotNull { row ->
                val r = row.policy?.record ?: return@mapNotNull null
                Policy(row.serverDomain.lowercase(), r.box.lowercase(), r.regGen, r.policyGen, r.grace, r.onLapse)
            }
            val access = direct?.servers.orEmpty().filter { it.on }
                .map { Access(it.serverDomain.lowercase(), it.addresses, it.prefixes, it.port ?: 443) }
            val apex = direct?.apex ?: DirectName.APEX
            val names = direct?.names.orEmpty().filter { n ->
                n.enabled && DirectName.labelOf(n.name.lowercase(), apex)?.let(DirectName::kind) is DirectName.Kind.Derived
            }.map { Name(it.name.lowercase(), it.serverDomain.lowercase(), it.addresses, if (it.caa == DirectName.CAA_OFF) DirectName.CAA_OFF else DirectName.CAA_PIN) }
            return AccountRenameCarry(policies, access, names, direct?.apex, serverOrder)
        }

        /** `<slug>--<old>.<apex>` → `<slug>--<new>.<apex>`, or null for any other name. */
        fun renamedDirectName(name: String, old: String, new: String): String? {
            val n = name.lowercase()
            val dot = n.indexOf('.')
            if (dot < 0) return null
            val label = n.substring(0, dot)
            val suffix = "--${old.lowercase()}"
            if (!label.endsWith(suffix) || label.length == suffix.length) return null
            return "${label.dropLast(suffix.length)}--${new.lowercase()}${n.substring(dot)}"
        }

        /**
         * The scope hash a policy signs for a box: its canonical name list (`control <box>`, `apps *.<box>`,
         * `apps *.<account>.<apex>`, sorted, `\n`-joined). Mirrors the webapp's `boxScopeSha256` and the box's
         * `scopeSha256Of`; null when [serverFqdn] isn't a server of [account].
         */
        fun boxScopeSha256(serverFqdn: String, account: String): String? {
            val fqdn = serverFqdn.lowercase()
            val acct = account.lowercase()
            val server = fqdn.substringBefore('.')
            if (server.isEmpty() || fqdn.length <= server.length + acct.length + 2) return null
            val apex = fqdn.substring(server.length + acct.length + 2)
            if (apex.isEmpty() || fqdn != "$server.$acct.$apex") return null
            val lines = listOf("control $fqdn", "apps *.$fqdn", "apps *.$acct.$apex").sorted()
            return HexUtil.encode(MessageDigest.getInstance("SHA-256").digest(lines.joinToString("\n").toByteArray(Charsets.UTF_8)))
        }
    }
}
