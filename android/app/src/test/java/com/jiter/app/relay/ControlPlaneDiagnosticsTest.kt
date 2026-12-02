package com.jiter.app.relay

import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class ControlPlaneDiagnosticsTest {
    private fun withResponses(responses: List<Pair<Int, String>>, block: (String) -> Unit) {
        val server = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val thread = Thread {
            try {
                for ((status, body) in responses) {
                    server.accept().use { socket ->
                        socket.soTimeout = 2_000
                        val reader = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8))
                        reader.readLine()
                        var contentLength = 0
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            if (line.startsWith("Content-Length:", ignoreCase = true)) {
                                contentLength = line.substringAfter(':').trim().toInt()
                            }
                        }
                        repeat(contentLength) { reader.read() }
                        val bytes = body.toByteArray(Charsets.UTF_8)
                        val header = "HTTP/1.1 $status Test\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n"
                        socket.getOutputStream().write(header.toByteArray(Charsets.US_ASCII))
                        socket.getOutputStream().write(bytes)
                        socket.getOutputStream().flush()
                    }
                }
            } catch (_: java.net.SocketException) {
                // The test may close the listener before all responses are used.
            }
        }.apply { isDaemon = true; start() }
        try {
            block("http://127.0.0.1:${server.localPort}")
        } finally {
            server.close()
            thread.join(3_000)
        }
    }

    @Test
    fun unauthorizedStatusIsReportedWithoutLeakingCredentialsOrResponse() {
        withResponses(List(2) { 401 to "secret response" }) { url ->
            val result = ControlPlaneClient.bootstrapWithDiagnostics(url, appKey = "secret app key")
            assertNull(result.result)
            assertEquals("CP HTTP 401", result.diagnostic)
            assertFalse(result.diagnostic!!.contains("secret"))
        }
    }

    @Test
    fun invalidJsonIsDistinguishedFromEmptyNodes() {
        withResponses(List(2) { 200 to "not json" }) { url ->
            val result = ControlPlaneClient.bootstrapWithDiagnostics(url)
            assertNull(result.result)
            assertEquals("CP invalid response", result.diagnostic)
        }
        withResponses(listOf(200 to "{\"ok\":true,\"nodes\":[]}")) { url ->
            val result = ControlPlaneClient.bootstrapWithDiagnostics(url)
            assertNotNull(result.result)
            assertEquals(0, result.result!!.nodes.size)
            assertNull(result.diagnostic)
        }
    }

    @Test
    fun retryCanRecoverAfterAnHttpError() {
        withResponses(listOf(503 to "unavailable", 200 to "{\"ok\":true,\"nodes\":[]}")) { url ->
            val result = ControlPlaneClient.bootstrapWithDiagnostics(url)
            assertNotNull(result.result)
            assertNull(result.diagnostic)
        }
    }

    @Test
    fun missingUrlHasAnExplicitDiagnostic() {
        val result = ControlPlaneClient.bootstrapWithDiagnostics("  ")
        assertNull(result.result)
        assertEquals("CP URL missing", result.diagnostic)
    }
}
