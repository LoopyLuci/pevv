package dev.pevv.app.core

/**
 * Unencrypted CSV of every item, in the Bitwarden column layout (src/pevv/extra.ts `exportCsv`; the vectors are
 * tests/shared/csv-export.json). Logins fill the login columns; every other kind becomes a `note` row whose notes hold
 * its fields. Passkeys PEVV keeps for other sites are left out.
 */
object PlainCsv {
    const val HEADER = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp"

    private val FIELDS: Map<String, List<Pair<String, String>>> = mapOf(
        "env" to listOf("name" to "Name", "value" to "Value", "env" to "Environment"),
        "apikey" to listOf("service" to "Service", "key" to "Key"),
        "card" to listOf("cardholder" to "Cardholder", "number" to "Number", "expiry" to "Expiry", "cvv" to "CVV", "pin" to "PIN"),
        "ssh" to listOf("privateKey" to "Private key", "publicKey" to "Public key", "passphrase" to "Passphrase"),
        "identity" to listOf("fullName" to "Name", "email" to "Email", "phone" to "Phone", "address" to "Address"),
    )

    private fun cell(v: String): String = if (v.any { it == ',' || it == '"' || it == '\n' || it == '\r' }) "\"" + v.replace("\"", "\"\"") + "\"" else v

    fun export(entries: List<Entry>): String {
        val rows = entries.filter { it.type != "passkey" }.map { e ->
            val login = e.type == "login"
            val lines = (listOf(e.notes ?: "") + (FIELDS[e.type] ?: emptyList()).map { (k, label) -> e.s(k)?.takeIf { it.isNotEmpty() }?.let { "$label: $it" } ?: "" })
                .filter { it.isNotEmpty() }
            listOf(
                e.folder ?: "", if (e.favorite) "1" else "", if (login) "login" else "note", e.title, lines.joinToString("\n"), "", "0",
                if (login) e.site ?: "" else "", if (login) e.username ?: "" else "", if (login) e.password ?: "" else "", if (login) e.s("totp") ?: "" else "",
            ).joinToString(",") { cell(it) }
        }
        return (listOf(HEADER) + rows).joinToString("\n") + "\n"
    }

    /** The variables of one environment, in item order, as `.env` text (serializeDotenv). */
    fun dotenv(entries: List<Entry>, env: String): String =
        Import.serializeDotenv(entries.filter { it.type == "env" && (it.s("env") ?: "dev") == env }.map { (it.s("name") ?: "") to (it.s("value") ?: "") })

    /** Environments that have at least one variable, in first-seen order. */
    fun envNames(entries: List<Entry>): List<String> =
        entries.filter { it.type == "env" && !it.s("name").isNullOrEmpty() }.map { it.s("env") ?: "dev" }.distinct()
}
