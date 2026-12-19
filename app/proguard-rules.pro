# Navigation type-safe routes are serialised with kotlinx.serialization.
-keepclassmembers @kotlinx.serialization.Serializable class com.cybershield.app.** {
    *** Companion;
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.cybershield.app.**$$serializer { *; }

# Strip verbose logging from release builds so nothing sensitive is ever logged.
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
