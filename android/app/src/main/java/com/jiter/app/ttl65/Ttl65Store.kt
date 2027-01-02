package com.jiter.app.ttl65

import android.content.Context

/**
 * Isolated preference store for the read-only TTL65 diagnostic switch.
 * It deliberately does not notify or restart the main VPN session.
 */
object Ttl65Store {
    private const val PREFS_NAME = "jiter_ttl65_diagnostics"
    private const val KEY_ENABLED = "validation_enabled"

    fun isEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_ENABLED, enabled).apply()
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}
