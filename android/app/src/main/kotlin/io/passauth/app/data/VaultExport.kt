package io.passauth.app.data

import io.passauth.core.exportVaultCsv
import io.passauth.core.exportVaultEncrypted
import io.passauth.core.exportVaultJson
import java.time.LocalDate

/** Export formats; the files themselves come from the Rust core (shared with the web vault). */
enum class ExportFormat(val label: String, val mime: String) {
    Encrypted("Encrypted JSON (recommended)", "application/json"),
    Json("JSON (not encrypted)", "application/json"),
    Csv("CSV (not encrypted)", "text/csv"),
    ;

    val encrypted: Boolean get() = this == Encrypted
}

object VaultExport {
    /**
     * What the file won't hold, for the page: live items that don't open here or need a newer app (they aren't in the
     * list the count comes from), and the vaults signed sharing keeps out. Empty: everything is in it.
     */
    fun missing(v: VaultData, sharing: SharingStatus): List<String> = buildList {
        fun items(n: Int) = if (n == 1) "1 item" else "$n items"
        v.unopenable.count { !it.trashed }.takeIf { it > 0 }?.let { add("${items(it)} that can't be opened on this phone") }
        v.newer.size.takeIf { it > 0 }?.let { add("${items(it)} saved by a newer version of PassAuth") }
        (sharing.refused + sharing.checking).forEach { add("The vault \"${it.name}\", which PassAuth doesn't use yet") }
        sharing.consent.forEach { add("The vault \"${it.name}\", which waits for you to accept it") }
    }

    /** Changes that wait for the user's decision go in as this phone has them; null: none. */
    fun conflictNote(v: VaultData): String? = when (val n = v.changes.conflicts) {
        0 -> null
        1 -> "1 item was also changed on another device. The file gets this phone's version."
        else -> "$n items were also changed on another device. The file gets this phone's versions."
    }

    /** What a CSV file holds of [items], and what it leaves out. */
    fun csvNote(items: List<Item>): String {
        val logins = items.count { it.kind == ItemKind.Login }
        val notes = items.count { it.kind == ItemKind.Note }
        return "CSV holds your $logins ${if (logins == 1) "login" else "logins"} and $notes secure ${if (notes == 1) "note" else "notes"}. " +
            "Cards, identities and SSH keys are left out, and so are passkeys, custom fields, tags and password history. Choose JSON for a full export."
    }

    /** The core rejects shorter export passwords. */
    const val MIN_PASSWORD = 10

    /** passauth-export-YYYY-MM-DD.json / .csv, or …-protected.json. */
    fun fileName(format: ExportFormat, date: LocalDate): String = when (format) {
        ExportFormat.Encrypted -> "passauth-export-$date-protected.json"
        ExportFormat.Json -> "passauth-export-$date.json"
        ExportFormat.Csv -> "passauth-export-$date.csv"
    }

    /** Validation of the export password fields; null when fine. */
    fun passwordProblem(password: String, confirm: String): String? = when {
        password.length < MIN_PASSWORD -> "Use at least $MIN_PASSWORD characters for the export password."
        password != confirm -> "The export passwords don't match."
        else -> null
    }

    /** Builds the file (CPU-bound: Argon2id for the encrypted format; call off the main thread). */
    fun build(format: ExportFormat, itemsJson: String, password: String?): String = when (format) {
        ExportFormat.Encrypted -> exportVaultEncrypted(itemsJson, requireNotNull(password))
        ExportFormat.Json -> exportVaultJson(itemsJson)
        ExportFormat.Csv -> exportVaultCsv(itemsJson)
    }
}
