package dev.pevv.app

import dev.pevv.app.sync.SyncRules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SyncRulesTest {
    @Test fun urlMustBeHttps() {
        assertEquals("https://abc.supabase.co", SyncRules.validateUrl("https://abc.supabase.co/"))
        assertEquals("https://sync.example.com:8443/base", SyncRules.validateUrl(" HTTPS://Sync.Example.com:8443/base/ "))
        for (bad in listOf("http://abc.supabase.co", "abc.supabase.co", "", "ftp://x.y", "https://u:p@x.y", "https://x.y/?a=1", "https://x.y/#f", "https://", "javascript:alert(1)")) {
            assertNull(bad, SyncRules.validateUrl(bad))
        }
    }

    @Test fun keyHasNoSpacesOrQuotes() {
        assertEquals("abc.def", SyncRules.validateKey("  abc.def "))
        assertNull(SyncRules.validateKey(""))
        assertNull(SyncRules.validateKey("a b"))
        assertNull(SyncRules.validateKey("a\"b"))
    }

    @Test fun missingSchemaIsRecognised() {
        assertTrue(SyncRules.serverNotSetUp(404, ""))
        assertTrue(SyncRules.serverNotSetUp(404, "{\"code\":\"PGRST202\"}"))
        assertTrue(SyncRules.serverNotSetUp(400, "{\"code\":\"PGRST205\",\"message\":\"x\"}"))
        assertTrue(SyncRules.serverNotSetUp(400, "{\"code\":\"42P01\"}"))
        assertFalse(SyncRules.serverNotSetUp(200, "[]"))
        assertFalse(SyncRules.serverNotSetUp(409, "{\"code\":\"23505\"}"))
        assertFalse(SyncRules.serverNotSetUp(401, "{\"message\":\"JWT expired\"}"))
    }

    @Test fun anonymousSignInsOff() {
        assertTrue(SyncRules.anonymousDisabled("{\"code\":\"anonymous_provider_disabled\",\"msg\":\"Anonymous sign-ins are disabled\"}"))
        assertFalse(SyncRules.anonymousDisabled("{\"msg\":\"rate limit\"}"))
    }
}
