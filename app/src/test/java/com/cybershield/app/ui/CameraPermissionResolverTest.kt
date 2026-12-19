package com.cybershield.app.ui

import com.cybershield.app.ui.qr.CameraPermissionResolver
import com.cybershield.app.ui.qr.CameraPermissionStatus
import org.junit.Assert.assertEquals
import org.junit.Test

/** Camera permission denial handling for the QR scanner. */
class CameraPermissionResolverTest {

    @Test fun grantedWins() =
        assertEquals(CameraPermissionStatus.GRANTED, CameraPermissionResolver.resolve(granted = true, shouldShowRationale = false, hasRequested = true))

    @Test fun notAskedYet() =
        assertEquals(CameraPermissionStatus.NOT_REQUESTED, CameraPermissionResolver.resolve(false, false, hasRequested = false))

    @Test fun deniedOnceCanAskAgain() =
        assertEquals(CameraPermissionStatus.DENIED, CameraPermissionResolver.resolve(false, shouldShowRationale = true, hasRequested = true))

    @Test fun deniedPermanentlyNeedsSettings() =
        assertEquals(CameraPermissionStatus.PERMANENTLY_DENIED, CameraPermissionResolver.resolve(false, shouldShowRationale = false, hasRequested = true))
}
