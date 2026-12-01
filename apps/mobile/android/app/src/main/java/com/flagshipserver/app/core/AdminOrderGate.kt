// Orders only an admin device can sign (owner rule 2026-10-15;
// docs/service-access-gating.md "Account members"): uninstall, "Runs on"
// ticking and unticking, an app's access list, API keys, database writes,
// ranks and the access mode. An admin-pinned box checks each one under the
// admin root and refuses the IRK, so a device without the root is shown the
// control read-only with one of these lines instead of sending an order the
// box will refuse. A demo account's device stands in for its owner (its box
// pins no root). The same rule as adding a server ([AddServerGate]) and the
// webapp's lib/addServerGate.js.

package com.flagshipserver.app.core

import com.flagshipserver.app.R

object AdminOrderGate {
    fun allows(holdsAdminRoot: Boolean, isDemoAccount: Boolean): Boolean =
        AddServerGate.allows(holdsAdminRoot, isDemoAccount)

    fun allows(app: AppState): Boolean = AddServerGate.allows(app)

    val UNINSTALL get() = FSStrings.get(R.string.only_an_admin_device_can_remove)
    val RUNS_ON get() = FSStrings.get(R.string.only_an_admin_device_can_change)
    val ACCESS_LIST get() = FSStrings.get(R.string.only_an_admin_device_can_change_2)
    val API_KEYS get() = FSStrings.get(R.string.only_an_admin_device_can_create)
    val DATABASE_WRITE get() = FSStrings.get(R.string.only_an_admin_device_can_change_3)
    /** The server page's orders (the webapp's SERVER_ADMIN_ONLY). */
    val SERVER get() = FSStrings.get(R.string.only_an_admin_device_can_change_4)
    /** `.com` checks the server order under the admin root (serverOrder.ts). */
    val SERVER_ORDER get() = FSStrings.get(R.string.only_an_admin_device_can_change_5)
    val SHARE get() = FSStrings.get(R.string.only_an_admin_device_can_share)
    /** A demo account's server page: the device holds no account keys (the operator runs the account). */
    val SAMPLE_ACCOUNT_SERVER get() = FSStrings.get(R.string.sample_account_server_admin_tools)

    /** What the server page offers: every admin tool on an admin device, read-only cards on any other device of the
     *  account, and on a demo account one line instead of the cards that need the account's keys (journal, power,
     *  the stack switch and every other admin order). Mirror of iOS AdminOrderGate.ServerPageTools. */
    enum class ServerPageTools {
        FULL, READ_ONLY, SAMPLE_ACCOUNT;

        val line: String? get() = when (this) {
            FULL -> null
            READ_ONLY -> SERVER
            SAMPLE_ACCOUNT -> SAMPLE_ACCOUNT_SERVER
        }

        /** The admin cards show at all (read-only on a non-admin device). */
        val showsCards: Boolean get() = this != SAMPLE_ACCOUNT
    }

    fun serverPage(holdsAdminRoot: Boolean, isDemoAccount: Boolean): ServerPageTools = when {
        isDemoAccount -> ServerPageTools.SAMPLE_ACCOUNT
        holdsAdminRoot -> ServerPageTools.FULL
        else -> ServerPageTools.READ_ONLY
    }

    fun serverPage(app: AppState): ServerPageTools =
        serverPage(holdsAdminRoot = Variant.forceAdminRoot || com.flagshipserver.app.keystore.Keystore.isAdminDevice(), isDemoAccount = app.isDemoAccountNow())
}
