package com.jiter.app.ttl65

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.view.LayoutInflater
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SwitchCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.jiter.app.R
import com.jiter.app.state.SessionStore

/** Isolated read-only TTL65 diagnostic UI. No VPN service calls are made here. */
object Ttl65DiagnosticDialog {
    private const val SAMPLE_IPV4_HEX =
        "4500001c0000000041116d810a4d000201010101c738003500080000"
    private const val SAMPLE_IPV6_HEX =
        "600000000008114120010db800000000000000000000000120010db80000000000000000000000020001020304050607"

    fun show(activity: AppCompatActivity) {
        val view = LayoutInflater.from(activity).inflate(R.layout.dialog_ttl65, null)
        val enabledSwitch = view.findViewById<SwitchCompat>(R.id.switchTtl65Enabled)
        val networkView = view.findViewById<TextView>(R.id.tvTtl65Network)
        val packetInput = view.findViewById<EditText>(R.id.etTtl65Packet)
        val sampleIPv4 = view.findViewById<MaterialButton>(R.id.btnTtl65SampleIPv4)
        val sampleIPv6 = view.findViewById<MaterialButton>(R.id.btnTtl65SampleIPv6)
        val inspectButton = view.findViewById<MaterialButton>(R.id.btnTtl65Inspect)
        val resultView = view.findViewById<TextView>(R.id.tvTtl65Result)

        enabledSwitch.isChecked = Ttl65Store.isEnabled(activity)
        packetInput.setText(SAMPLE_IPV4_HEX)
        networkView.text = activity.getString(
            R.string.ttl65_network_status,
            activeNetworkLabel(activity),
        )

        fun runInspection() {
            val enabled = enabledSwitch.isChecked
            if (!enabled) {
                resultView.text = activity.getString(R.string.ttl65_status_skipped)
                return
            }

            val packet = parseHexPacket(packetInput.text.toString())
            if (packet == null) {
                resultView.text = activity.getString(R.string.ttl65_invalid_hex)
                return
            }

            val values = Ttl65NativeBridge.inspect(packet, enabled = true)
            resultView.text = values?.let { formatReport(it) }
                ?: activity.getString(R.string.ttl65_native_unavailable)
        }

        enabledSwitch.setOnCheckedChangeListener { _, isChecked ->
            // Preference-only update: intentionally no VPN reload/restart.
            Ttl65Store.setEnabled(activity, isChecked)
            runInspection()
        }
        sampleIPv4.setOnClickListener {
            packetInput.setText(SAMPLE_IPV4_HEX)
            runInspection()
        }
        sampleIPv6.setOnClickListener {
            packetInput.setText(SAMPLE_IPV6_HEX)
            runInspection()
        }
        inspectButton.setOnClickListener { runInspection() }

        runInspection()
        MaterialAlertDialogBuilder(activity)
            .setTitle(R.string.dialog_ttl65_title)
            .setView(view)
            .setNegativeButton(R.string.action_close, null)
            .show()
    }

    private fun formatReport(values: IntArray): String {
        if (values.size != Ttl65NativeBridge.ARRAY_SIZE) {
            return "Invalid native diagnostic result"
        }

        val status = values[Ttl65NativeBridge.INDEX_STATUS]
        if (status == Ttl65NativeBridge.STATUS_SKIPPED_OFF) {
            return "SKIPPED_OFF — validation disabled"
        }

        val ipVersion = values[Ttl65NativeBridge.INDEX_IP_VERSION]
        val ipLabel = when (ipVersion) {
            4 -> "IPv4"
            6 -> "IPv6"
            else -> "Unknown"
        }
        val ttlText = if (ipVersion == 4 || ipVersion == 6) {
            values[Ttl65NativeBridge.INDEX_TTL].toString()
        } else {
            "--"
        }
        val matchText = if (ipVersion == 4 || ipVersion == 6) {
            if (values[Ttl65NativeBridge.INDEX_TTL65_MATCH] == 1) "YES (65)" else "NO"
        } else {
            "--"
        }
        val checksumText = when {
            ipVersion == 6 -> "N/A (IPv6)"
            values[Ttl65NativeBridge.INDEX_CHECKSUM] == Ttl65NativeBridge.CHECKSUM_VALID -> "valid"
            values[Ttl65NativeBridge.INDEX_CHECKSUM] == Ttl65NativeBridge.CHECKSUM_INVALID -> "invalid"
            else -> "not evaluated"
        }

        return buildString {
            appendLine("Status  : ${statusName(status)}")
            appendLine("Packet  : $ipLabel | TTL/HopLimit=$ttlText | TTL65=$matchText")
            appendLine(
                "Lengths : header=${values[Ttl65NativeBridge.INDEX_HEADER_LEN]} | " +
                    "total=${values[Ttl65NativeBridge.INDEX_TOTAL_LEN]} | " +
                    "payload=${values[Ttl65NativeBridge.INDEX_PAYLOAD_LEN]} | " +
                    "trailing=${values[Ttl65NativeBridge.INDEX_TRAILING]}",
            )
            appendLine("Checksum: $checksumText")
            append("Read-only inspection; packet buffer unchanged")
        }
    }

    private fun statusName(status: Int): String = when (status) {
        Ttl65NativeBridge.STATUS_OK -> "OK"
        Ttl65NativeBridge.STATUS_SKIPPED_OFF -> "SKIPPED_OFF"
        Ttl65NativeBridge.STATUS_ERR_ARG -> "ERR_ARG"
        Ttl65NativeBridge.STATUS_ERR_BOUNDS -> "ERR_BOUNDS"
        Ttl65NativeBridge.STATUS_ERR_VERSION -> "ERR_VERSION"
        Ttl65NativeBridge.STATUS_ERR_IHL -> "ERR_IHL"
        Ttl65NativeBridge.STATUS_ERR_LENGTH -> "ERR_LENGTH"
        Ttl65NativeBridge.STATUS_ERR_CHECKSUM -> "ERR_CHECKSUM"
        Ttl65NativeBridge.STATUS_ERR_JUMBO -> "ERR_JUMBO (jumbogram rejected)"
        else -> "UNKNOWN($status)"
    }

    private fun parseHexPacket(raw: String): ByteArray? {
        var normalized = raw.trim().filter {
            !it.isWhitespace() && it != ':' && it != '-'
        }
        if (normalized.startsWith("0x", ignoreCase = true)) {
            normalized = normalized.substring(2)
        }
        if (normalized.isEmpty() || normalized.length % 2 != 0) return null
        if (normalized.any {
                it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F'
            }
        ) {
            return null
        }
        return ByteArray(normalized.length / 2) { index ->
            normalized.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }

    private fun activeNetworkLabel(context: Context): String {
        try {
            val manager =
                context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val network = manager.activeNetwork
            if (network != null) {
                val capabilities = manager.getNetworkCapabilities(network)
                when {
                    capabilities == null -> return "Unknown"
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> return "Wi-Fi"
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> return "Mobile"
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> return "Ethernet"
                    else -> return "Unknown"
                }
            }
        } catch (_: Exception) {
            // Fall back to the session's last observed network label.
        }

        val observed = SessionStore.snapshot.value.networkType
        return when {
            observed.isBlank() || observed == "Unknown" -> "Unknown"
            else -> observed
        }
    }
}
