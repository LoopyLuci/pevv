package dev.pevv.app

import dev.pevv.app.core.Reconcile
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The guard for a direct-sync copy that replaces a vault (`adoptRemote` in src/pevv/store.ts). */
class ReconcileAdoptTest {
    @Test fun aDeviceWithNoVaultTakesAnyVaultItWasNotToldToDrop() {
        assertTrue(Reconcile.mayAdopt(null, 0, "v1", 1, revokedLocally = false))
        assertFalse(Reconcile.mayAdopt(null, 0, "v1", 1, revokedLocally = true))
    }

    @Test fun aVaultIsOnlyReplacedByANewerCopyOfItself() {
        assertTrue(Reconcile.mayAdopt("v1", 3, "v1", 4, revokedLocally = false))
        assertFalse(Reconcile.mayAdopt("v1", 3, "v1", 3, revokedLocally = false))
        assertFalse(Reconcile.mayAdopt("v1", 3, "v1", 2, revokedLocally = false))
        assertFalse(Reconcile.mayAdopt("v1", 3, "v2", 9, revokedLocally = false))
        assertFalse(Reconcile.mayAdopt("v1", 3, "v1", 4, revokedLocally = true))
    }
}
