package io.github.feg55.zarp.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AppUpdatesTest {
    @Test fun comparesNumericVersionsAndBuildMetadata() {
        assertEquals(
            AppRelease("1.10.0", "https://github.com/ZarpVPN/Zarp-Android/releases/tag/v1.10.0"),
            AppUpdates.newerThan("1.9.9+build", "v1.10.0"),
        )
        assertEquals("1.10.0", AppUpdates.newerThan("1.10.0-rc.2", "v1.10.0")?.version)
        assertNull(AppUpdates.newerThan("1.10.0+build", "v1.10.0"))
        assertNull(AppUpdates.newerThan("1.11.0", "v1.10.0"))
    }

    @Test fun ignoresNonStableOrInvalidTags() {
        assertNull(AppUpdates.newerThan("1.9.9", "v1.10.0-rc.1"))
        assertNull(AppUpdates.newerThan("1.9.9", "v1.10.0/redirect"))
        assertNull(AppUpdates.newerThan("development", "v1.10.0"))
    }
}
