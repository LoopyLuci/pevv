package dev.pevv.app.sync

import java.net.URI

/** Pure rules for the sync server setting and its errors (no Android types, so they run in plain unit tests). Mirrors host/config.ts and syncStatus.ts. */
object SyncRules {
    /** An address typed by the user: https only, a host, no credentials, query or fragment. Returns it without a trailing slash, or null. */
    fun validateUrl(raw: String): String? {
        val u = try { URI(raw.trim()) } catch (_: Exception) { return null }
        if (!"https".equals(u.scheme, ignoreCase = true) || u.host.isNullOrEmpty() || u.userInfo != null || u.rawQuery != null || u.rawFragment != null) return null
        val port = if (u.port > 0) ":${u.port}" else ""
        return "https://${u.host.lowercase()}$port${u.rawPath.orEmpty()}".trimEnd('/')
    }

    /** The anon key as typed, or null when it is empty or has spaces or quotes in it. */
    fun validateKey(raw: String): String? = raw.trim().takeIf { k -> k.isNotEmpty() && k.none { it.isWhitespace() || it == '"' } }

    /** True when a PostgREST answer means the server has no PEVV tables or functions: HTTP 404, PGRST202, PGRST205 or 42P01. */
    fun serverNotSetUp(httpCode: Int, body: String): Boolean =
        httpCode == 404 || listOf("PGRST202", "PGRST205", "42P01").any { body.contains("\"$it\"") }

    /** True when GoTrue refused an anonymous sign-up because the project has anonymous sign-ins switched off. */
    fun anonymousDisabled(body: String): Boolean =
        body.contains("anonymous_provider_disabled") || body.contains("Anonymous sign-ins are disabled", ignoreCase = true)
}
