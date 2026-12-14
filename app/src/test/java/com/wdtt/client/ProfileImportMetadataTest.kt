package com.wdtt.client

import android.app.Application
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [28])
class ProfileImportMetadataTest {
    @Test
    fun keepsListenerPortsAndDiagnosticKeyFromQwdttLink() {
        val link = "qwdtt://config?peer=example.org%3A56100&pass=test&hashes=&dk=key&raw=56103&direct=56102"
        val profile = requireNotNull(SubscriptionImport.parsePayload(link)).profiles.single()

        assertEquals("example.org:56100", profile.peer)
        assertEquals("key", profile.diagKey)
        assertEquals(56103, profile.rawPort)
        assertEquals(56102, profile.directPort)
    }

    @Test
    fun ignoresInvalidOrMissingOptionalPortsInJson() {
        val payload = """[{"peer":"example.org","password":"test","rawPort":70000}]"""
        val profile = requireNotNull(SubscriptionImport.parsePayload(payload)).profiles.single()

        assertEquals("example.org", profile.peer)
        assertNull(profile.rawPort)
        assertNull(profile.directPort)
    }
}
