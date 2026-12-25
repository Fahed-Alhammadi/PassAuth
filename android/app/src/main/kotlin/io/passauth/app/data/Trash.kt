package io.passauth.app.data

/** What the trash says about its deadline (the server's admin setting `trash_days`). */
object Trash {
    /**
     * [days]: null: the server hasn't said (an older one never does), so nothing is promised; 0: items stay. A vault with a record of changes is emptied by the apps,
     * which watch an item for at least [Manifests.MIN_TRASH_WATCH_DAYS] days first; so "about", never a date.
     */
    fun rule(days: Long?, vaults: List<VaultInfo>): String {
        if (days == null) return "Your server decides how long items stay in the trash."
        if (days < 1) return "Items stay in the trash until you restore them or delete them forever."
        val n = if (vaults.any { it.manifest != ManifestState.None }) maxOf(days, Manifests.MIN_TRASH_WATCH_DAYS) else days
        return "Items are deleted forever after about $n ${if (n == 1L) "day" else "days"} in the trash."
    }
}
