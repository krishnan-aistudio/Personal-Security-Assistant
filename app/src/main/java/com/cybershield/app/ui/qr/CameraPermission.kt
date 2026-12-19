package com.cybershield.app.ui.qr

/** UI state of the camera permission, derived from what Android reports. */
enum class CameraPermissionStatus {
    /** Not asked yet in this session. */
    NOT_REQUESTED,
    GRANTED,
    /** Denied, but Android still allows asking again. */
    DENIED,
    /** Denied with "don't ask again" (or blocked by policy): only Settings can change it. */
    PERMANENTLY_DENIED,
}

object CameraPermissionResolver {
    /**
     * @param granted current permission check result
     * @param shouldShowRationale `shouldShowRequestPermissionRationale` for CAMERA
     * @param hasRequested whether CyberShield asked at least once in this session
     */
    fun resolve(granted: Boolean, shouldShowRationale: Boolean, hasRequested: Boolean): CameraPermissionStatus = when {
        granted -> CameraPermissionStatus.GRANTED
        !hasRequested -> CameraPermissionStatus.NOT_REQUESTED
        shouldShowRationale -> CameraPermissionStatus.DENIED
        else -> CameraPermissionStatus.PERMANENTLY_DENIED
    }
}
