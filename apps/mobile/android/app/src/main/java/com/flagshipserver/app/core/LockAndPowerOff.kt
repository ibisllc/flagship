// Lock & power-off: the two modes of a `server.power` command (BoxCommand.kt; Q01 P32). The old `power-off`
// PhoneOrder form is gone from this app.
//
// The old dead-man switch (set-deadman-policy/v1, deadman-affirm/v1) is retired:
// it is the serving policy's `lock-server` now (ServingAuthority.kt).

package com.flagshipserver.app.core

/** Power action mode — poweroff ("off") or reboot ("restart"). Enum-style
 *  guard: the canonical bytes only ever commit to a known literal, matching
 *  the TS `powerOffModeToken`. */
enum class PowerMode(val wire: String) {
    OFF("off"),
    RESTART("restart");

    companion object {
        fun fromWire(s: String): PowerMode? = entries.firstOrNull { it.wire == s }
    }
}
