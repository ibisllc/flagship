// Which account and device the phone route claims the bare name as. Normally the open session's. With "Require
// passphrase at launch" on, a call push that woke the app finds no session (the passphrase rule keeps the account shut
// until the owner types it), yet a call answered with the locked call key still needs the bare name for its media. Then,
// and only while a call rings or runs here, the route uses what the device kept after its first unlock: the active
// profile, its registered device ID and the stored account device key (never one derived from the account key). With
// none of them kept, there is no route, and the call says "Unlock to answer" instead of connecting without audio.

package com.flagshipserver.app.phoneroute

data class PhoneRouteIdentity(val account: String, val deviceId: String) {
    companion object {
        private val DEVICE_ID = Regex("^[0-9a-f]{32}$")

        fun resolve(
            sessionAccount: String?,
            sessionDeviceId: String?,
            callActive: Boolean,
            keptAccount: String?,
            keptDeviceId: String?,
            hasKeptDeviceKey: (account: String, deviceId: String) -> Boolean,
        ): PhoneRouteIdentity? {
            val sa = sessionAccount?.takeIf { it.isNotEmpty() }
            if (sa != null) {
                val sd = sessionDeviceId?.takeIf { it.isNotEmpty() } ?: return null
                return PhoneRouteIdentity(sa, sd)
            }
            if (!callActive) return null
            val ka = keptAccount?.takeIf { it.isNotEmpty() } ?: return null
            val kd = keptDeviceId?.takeIf { DEVICE_ID.matches(it) } ?: return null
            return if (hasKeptDeviceKey(ka, kd)) PhoneRouteIdentity(ka, kd) else null
        }
    }
}
