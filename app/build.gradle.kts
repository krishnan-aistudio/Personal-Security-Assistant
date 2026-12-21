import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ksp)
    alias(libs.plugins.hilt)
}

/**
 * Online-protection settings, read from (in order) a Gradle property, an environment variable or
 * local.properties, so no server address or key is committed. Example local.properties entries:
 *   cybershield.backendUrl=https://cybershield-api.example.workers.dev
 *   cybershield.firebase.appId=1:1234567890:android:abc123
 */
val localProperties = Properties().apply {
    val file = rootProject.file("local.properties")
    if (file.isFile) file.inputStream().use(::load)
}

fun onlineSetting(name: String): String {
    val envName = name.uppercase().replace('.', '_')
    val value = (findProperty(name) as String?) ?: System.getenv(envName) ?: localProperties.getProperty(name) ?: ""
    return value.trim().replace("\\", "\\\\").replace("\"", "\\\"")
}

/**
 * Release signing, read the same way (Gradle property, environment variable, then local.properties):
 *   cybershield.signing.storeFile=/path/to/cybershield-release.jks   (env CYBERSHIELD_SIGNING_STOREFILE)
 *   cybershield.signing.storePassword=...                           (env CYBERSHIELD_SIGNING_STOREPASSWORD)
 *   cybershield.signing.keyAlias=cybershield                        (env CYBERSHIELD_SIGNING_KEYALIAS)
 *   cybershield.signing.keyPassword=...                             (env CYBERSHIELD_SIGNING_KEYPASSWORD)
 * When no keystore is configured the release APK is built unsigned, as before.
 */
fun signingSetting(name: String): String? {
    val envName = name.uppercase().replace('.', '_')
    return ((findProperty(name) as String?) ?: System.getenv(envName) ?: localProperties.getProperty(name))
        ?.trim()?.takeIf { it.isNotEmpty() }
}

val releaseStoreFile = signingSetting("cybershield.signing.storeFile")?.let { file(it) }?.takeIf { it.isFile }

android {
    namespace = "com.cybershield.app"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        applicationId = "com.cybershield.app"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "1.0.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables { useSupportLibrary = true }

        // Billing backend selection. The mock repository is used until Play Console products exist.
        buildConfigField("boolean", "USE_PLAY_BILLING", "false")

        // Optional online protection. Empty values keep the app fully offline for that part.
        buildConfigField("String", "BACKEND_BASE_URL", "\"${onlineSetting("cybershield.backendUrl")}\"")
        buildConfigField("String", "FIREBASE_APP_ID", "\"${onlineSetting("cybershield.firebase.appId")}\"")
        buildConfigField("String", "FIREBASE_API_KEY", "\"${onlineSetting("cybershield.firebase.apiKey")}\"")
        buildConfigField("String", "FIREBASE_PROJECT_ID", "\"${onlineSetting("cybershield.firebase.projectId")}\"")
        buildConfigField("String", "FIREBASE_SENDER_ID", "\"${onlineSetting("cybershield.firebase.senderId")}\"")
    }

    signingConfigs {
        if (releaseStoreFile != null) {
            create("release") {
                storeFile = releaseStoreFile
                storePassword = signingSetting("cybershield.signing.storePassword")
                keyAlias = signingSetting("cybershield.signing.keyAlias") ?: "cybershield"
                keyPassword = signingSetting("cybershield.signing.keyPassword")
                    ?: signingSetting("cybershield.signing.storePassword")
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.findByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true
    }

    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }
}

ksp {
    arg("room.schemaLocation", "$projectDir/schemas")
    arg("room.generateKotlin", "true")
}

dependencies {
    implementation(project(":domain"))

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.core.splashscreen)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material3.adaptive.navigation.suite)
    implementation(libs.androidx.compose.material.icons.extended)
    debugImplementation(libs.androidx.compose.ui.tooling)

    implementation(libs.androidx.navigation.compose)
    implementation(libs.androidx.hilt.navigation.compose)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)

    implementation(libs.hilt.android)
    ksp(libs.hilt.compiler)

    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)
    implementation(libs.androidx.datastore.preferences)

    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.mlkit.barcode.scanning)

    implementation(libs.billing.ktx)

    implementation(libs.androidx.work.runtime.ktx)
    implementation(platform(libs.firebase.bom))
    implementation(libs.firebase.messaging)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.robolectric)
    testImplementation(libs.androidx.test.core)
    testImplementation(libs.androidx.room.testing)
    testImplementation(libs.truth)

    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.espresso.core)
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
}
