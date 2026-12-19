
package unshield.suvo.app.license

import unshield.suvo.app.R
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONObject
import java.io.IOException
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

data class LicenseResult(
    val ok: Boolean,
    val message: String = "",
    val tokens: String = "",
    val availableTokens: String = "",
    val status: String = ""
)

data class LicencePolicy(
    val ok: Boolean,
    val keyRequired: Boolean = true,
    val message: String = ""
)

class LicenseManager(private val context: Context) {

    private val prefs = context.getSharedPreferences(
        "fortify_license",
        Context.MODE_PRIVATE
    )

    private val baseUrl: String
        get() = context.getString(R.string.server_base_url)
            .trim().trimEnd('/')

    fun savedKey(): String? =
        prefs.getString("license_key", null)

    fun logout() {
        prefs.edit().clear().apply()
    }

    fun availableTokens(): String =
        prefs.getString("available_tokens", "0") ?: "0"

    fun totalTokens(): String =
        prefs.getString("total_tokens", "0") ?: "0"

    fun cachedKeyRequired(): Boolean =
        prefs.getBoolean("licence_key_required", true)

    // -------------------------------------------------
    // APP + DEVICE INFORMATION
    // -------------------------------------------------

    private fun appInfo(): JSONObject {
        val info = context.applicationInfo
        val apkHash = sha256File(File(info.sourceDir))

        val version = try {
            val p = if (Build.VERSION.SDK_INT >= 33) {
                context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.PackageInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo(
                    context.packageName, 0
                )
            }
            p.versionName ?: "unknown"
        } catch (_: Exception) {
            "unknown"
        }

        return JSONObject().apply {
            put("app_version", version)
            put("package", context.packageName)
            put("sha256", apkHash)
        }
    }

    private fun deviceInfo(): JSONObject {
        return JSONObject().apply {
            put("manufacturer", Build.MANUFACTURER)
            put("model", Build.MODEL)
            put("android_version", Build.VERSION.RELEASE)
            put("sdk", Build.VERSION.SDK_INT)
            put("app", appInfo())
        }
    }

    private fun sha256File(file: File): String {
    return try {
        if (!file.exists()) {
            throw IOException("File does not exist: ${file.absolutePath}")
        }

        if (!file.isFile) {
            throw IOException("Path is not a file: ${file.absolutePath}")
        }

        if (!file.canRead()) {
            throw IOException("File is not readable: ${file.absolutePath}")
        }

        val digest = MessageDigest.getInstance("SHA-256")

        file.inputStream().buffered().use { input ->
            val buffer = ByteArray(8192)

            while (true) {
                val count = input.read(buffer)
                if (count == -1) break
                digest.update(buffer, 0, count)
            }
        }

        digest.digest().joinToString("") {
            "%02x".format(it)
        }

    } catch (_: Exception) {
        "Hash calculation unavailable"
    }
}

    // -------------------------------------------------
    // HTTP REQUEST
    // -------------------------------------------------

    private fun post(path: String, body: JSONObject): JSONObject {
        val connection = (URL("$baseUrl$path")
            .openConnection() as HttpURLConnection)

        try {
            connection.requestMethod = "POST"
            connection.connectTimeout = 15000
            connection.readTimeout = 20000
            connection.doOutput = true
            connection.setRequestProperty(
                "Content-Type", "application/json"
            )
            connection.setRequestProperty(
                "Accept", "application/json"
            )

            connection.outputStream.use {
                it.write(body.toString().toByteArray(Charsets.UTF_8))
            }

            val responseCode = connection.responseCode
            val stream = if (responseCode in 200..299) {
                connection.inputStream
            } else {
                connection.errorStream
            }

            val response = stream?.bufferedReader()?.use {
                it.readText()
            } ?: ""

            return JSONObject(response)
        } finally {
            connection.disconnect()
        }
    }

    private fun requestBody(key: String): JSONObject {
        return JSONObject().apply {
            put("key", key)
        }
    }

    private fun errorMessage(json: JSONObject): String {
        return json.optJSONObject("error")
            ?.optString("message", "Request failed")
            ?: "Request failed"
    }

    // -------------------------------------------------
    // AUTHENTICATION
    // POST /auth
    // -------------------------------------------------

    fun authenticate(key: String): LicenseResult {
        return try {
            val body = requestBody(key).apply {
                put("device", deviceInfo())
            }

            val response = post("/auth", body)

            if (!response.optBoolean("ok", false)) {
                return LicenseResult(
                    false,
                    errorMessage(response)
                )
            }

            val result = response.optJSONObject("result")
                ?: return LicenseResult(false, "Invalid server response")

            val tokens = result.optString("tokens", "0")
            val available = result.optString("available_tokens", "0")

            prefs.edit()
                .putString("license_key", key)
                .putString("total_tokens", tokens)
                .putString("available_tokens", available)
                .apply()

            LicenseResult(
                ok = true,
                tokens = tokens,
                availableTokens = available
            )

        } catch (e: Exception) {
            LicenseResult(false, e.message ?: "Network error")
        }
    }

    // -------------------------------------------------
    // STATUS
    // POST /status
    // -------------------------------------------------

    fun checkStatus(key: String): LicenseResult {
        return try {
            val response = post("/status", requestBody(key))

            if (!response.optBoolean("ok", false)) {
                return LicenseResult(
                    false,
                    errorMessage(response)
                )
            }

            val status = response.optJSONObject("result")
                ?.optString("status", "")
                ?: ""

            LicenseResult(
                ok = status.equals("active", true),
                message = if (status.equals("active", true))
                    "" else "License status: $status",
                status = status
            )

        } catch (e: Exception) {
            LicenseResult(false, e.message ?: "Network error")
        }
    }

    // -------------------------------------------------
    // CONSUME TOKEN
    // POST /keyused
    // -------------------------------------------------

    fun useToken(key: String): LicenseResult {
        return try {
            val response = post("/keyused", requestBody(key))

            if (!response.optBoolean("ok", false)) {
                return LicenseResult(
                    false,
                    errorMessage(response)
                )
            }

            LicenseResult(true)

        } catch (e: Exception) {
            LicenseResult(false, e.message ?: "Network error")
        }
    }

    // -------------------------------------------------
    // LICENCE POLICY CHECK
    // POST /licence -> { "ok": true, "result": { "keyrequired": true/false } }
    // -------------------------------------------------

    fun fetchLicencePolicy(): LicencePolicy {
        return try {
            val body = JSONObject().apply {
                put("device", deviceInfo())
                savedKey()?.takeIf { it.isNotBlank() }?.let { put("key", it) }
            }
            val response = post("/licence", body)
            if (response.has("ok") && !response.optBoolean("ok", false)) {
                return LicencePolicy(
                    ok = false,
                    keyRequired = cachedKeyRequired(),
                    message = errorMessage(response)
                )
            }
            val target = response.optJSONObject("result") ?: response
            val keyReq = when {
                target.has("keyrequired") -> target.optBoolean("keyrequired", true)
                target.has("keyRequired") -> target.optBoolean("keyRequired", true)
                target.has("key_required") -> target.optBoolean("key_required", true)
                else -> true
            }
            prefs.edit().putBoolean("licence_key_required", keyReq).apply()
            LicencePolicy(ok = true, keyRequired = keyReq)
        } catch (e: Exception) {
            LicencePolicy(
                ok = false,
                keyRequired = cachedKeyRequired(),
                message = e.message ?: "Network error"
            )
        }
    }
}
