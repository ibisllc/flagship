// Debug builds only: hands `adb shell am broadcast` extras to the push handler, as FCM or UnifiedPush would, so a
// killed app can be woken by a call push on an emulator without Google Play services. Only the shell may send it
// (android.permission.DUMP). `--ez plantCallKey true` first stores a test call key in the Keystore, standing in for
// "Answer calls while Flagship is locked".

package com.flagshipserver.app.push

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import com.flagshipserver.app.calls.KeystoreCallKeyVault
import com.flagshipserver.app.calls.VoiciCallCenter
import com.flagshipserver.app.calls.VoiciCallKey
import kotlinx.serialization.json.JsonObject

class GymPushReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = context.applicationContext
        Log.i(TAG, "push into a process with ${if (VoiciCallCenter.ui.value.phase == VoiciCallCenter.Phase.Idle) "no call" else "a call"}")
        if (intent.getBooleanExtra("plantCallKey", false)) {
            val vault = KeystoreCallKeyVault(app)
            val signer = vault.generate("gym-caller")
            vault.save(VoiciCallKey("gym-caller", "cd".repeat(16), "page-1", "00".repeat(32), JsonObject(emptyMap()), signer))
            Log.i(TAG, "planted a call key")
        }
        val data = mutableMapOf<String, String>()
        intent.extras?.keySet()?.forEach { k -> intent.getStringExtra(k)?.let { data[k] = it } }
        if (data["issuedAt"] == "now") data["issuedAt"] = System.currentTimeMillis().toString()
        val pending = goAsync()
        PushMessageHandler.handle(app, data, messageId = null)
        Thread {
            var last: VoiciCallCenter.Phase? = null
            repeat(40) {
                val p = VoiciCallCenter.ui.value.phase
                if (p != last) Log.i(TAG, "phase $p ${VoiciCallCenter.ui.value.endCode ?: ""}")
                last = p
                Thread.sleep(200)
            }
            pending.finish()
        }.start()
    }

    private companion object { const val TAG = "gym-push" }
}
