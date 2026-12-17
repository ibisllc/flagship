package com.flagshipserver.app.desk

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.Person
import com.flagshipserver.app.R
import com.flagshipserver.app.calls.CallRinger
import com.flagshipserver.app.calls.VoiciCallCenter
import com.flagshipserver.app.core.FSStrings

/** A desk's ring: the same full-screen incoming call notification and ringtone as a voi.ci call. */
object DeskRinger {
    const val NOTIF_ID = 7310
    const val SHIFT_NOTIF_ID = 7311
    private const val SHIFT_CHANNEL = "flagship.desk.shift"

    fun activity(context: Context, action: String, code: Int): PendingIntent = PendingIntent.getActivity(
        context, code,
        Intent(context, DeskActivity::class.java).setAction(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )

    fun incoming(context: Context, org: String): Notification {
        VoiciCallCenter.ensureChannel(context)
        val show = activity(context, DeskActivity.ACTION_SHOW, 7310)
        val answer = activity(context, DeskActivity.ACTION_ANSWER, 7311)
        val decline = PendingIntent.getService(
            context, 7312, Intent(context, DeskShiftService::class.java).setAction(DeskShiftService.ACTION_DECLINE),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val title = FSStrings.get(R.string.desk_call_for, org)
        return NotificationCompat.Builder(context, VoiciCallCenter.CHANNEL_ID)
            .setSmallIcon(android.R.drawable.sym_call_incoming)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setContentTitle(title)
            .setContentIntent(show)
            .setOngoing(true)
            .setFullScreenIntent(show, true)
            .setStyle(NotificationCompat.CallStyle.forIncomingCall(Person.Builder().setName(title).setImportant(true).build(), decline, answer))
            .build()
    }

    fun onShift(context: Context, org: String): Notification {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(SHIFT_CHANNEL, FSStrings.get(R.string.desk_shift_channel), NotificationManager.IMPORTANCE_LOW),
        )
        return NotificationCompat.Builder(context, SHIFT_CHANNEL)
            .setSmallIcon(android.R.drawable.sym_action_call)
            .setContentTitle(FSStrings.get(R.string.desk_shift_notification, org))
            .setContentText(FSStrings.get(R.string.desk_shift_notification_body))
            .setContentIntent(activity(context, DeskActivity.ACTION_SHOW, 7313))
            .setOngoing(true)
            .setSilent(true)
            .build()
    }

    fun ring(context: Context, org: String) {
        context.getSystemService(NotificationManager::class.java).notify(NOTIF_ID, incoming(context, org))
        CallRinger.start(context)
    }

    fun clear(context: Context) {
        context.getSystemService(NotificationManager::class.java).cancel(NOTIF_ID)
        CallRinger.stop()
    }
}
