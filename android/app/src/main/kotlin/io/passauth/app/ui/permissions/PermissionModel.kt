package io.passauth.app.ui.permissions

/** The state of a runtime permission, as its row shows it. */
enum class Access {
    /** Granted. */
    On,
    /** Can be asked (again). */
    Off,
    /** Never requested. */
    NotAsked,
    /** Denied for good: only Android's app settings can change it. */
    Blocked,
}

/** Pure logic (unit-tested). */
object PermissionModel {
    /**
     * A runtime permission. Android answers "should show rationale" = false both before
     * the first request and after a permanent denial, so [asked] tells them apart.
     */
    fun runtime(granted: Boolean, asked: Boolean, rationale: Boolean): Access = when {
        granted -> Access.On
        rationale -> Access.Off
        asked -> Access.Blocked
        else -> Access.NotAsked
    }
}
