package com.flagshipserver.app.ui.screens.desk

import android.text.format.DateFormat
import android.text.format.DateUtils
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import java.util.Date

@Composable
internal fun clock(at: Long): String = DateFormat.getTimeFormat(LocalContext.current).format(Date(at))

internal fun elapsed(seconds: Int): String = DateUtils.formatElapsedTime(seconds.toLong())
