package io.passauth.app

import io.passauth.app.data.AppJson
import io.passauth.app.data.Onboarding
import io.passauth.app.data.Stored
import io.passauth.app.ui.permissions.Access
import io.passauth.app.ui.permissions.PermissionModel
import org.junit.Assert.assertEquals
import org.junit.Test

class PermissionsTest {
    @Test
    fun onboardingSurvivesStorageAndOldFilesDefault() {
        val s = Stored(onboarding = Onboarding(cameraAsked = true, notificationsAsked = true))
        val back = AppJson.decodeFromString(Stored.serializer(), AppJson.encodeToString(Stored.serializer(), s))
        assertEquals(s.onboarding, back.onboarding)
        // Files of versions that had a first-launch screen have more fields.
        val old = """{"deviceId":"d","onboarding":{"permissionsShown":true,"cameraAsked":true,"offerBiometric":true,"pushOfferDismissed":true}}"""
        assertEquals(Onboarding(cameraAsked = true, pushOfferDismissed = true), AppJson.decodeFromString(Stored.serializer(), old).onboarding)
        // Files written before this feature have no "onboarding".
        assertEquals(Onboarding(), AppJson.decodeFromString(Stored.serializer(), """{"deviceId":"d"}""").onboarding)
    }

    @Test
    fun runtimePermissionStates() {
        assertEquals(Access.On, PermissionModel.runtime(granted = true, asked = true, rationale = false))
        assertEquals(Access.NotAsked, PermissionModel.runtime(granted = false, asked = false, rationale = false))
        assertEquals(Access.Off, PermissionModel.runtime(granted = false, asked = true, rationale = true))
        // Denied once elsewhere (rationale) even if this screen never asked.
        assertEquals(Access.Off, PermissionModel.runtime(granted = false, asked = false, rationale = true))
        assertEquals(Access.Blocked, PermissionModel.runtime(granted = false, asked = true, rationale = false))
    }
}
