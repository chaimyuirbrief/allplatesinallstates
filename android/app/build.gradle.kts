import java.util.Properties

plugins {
    id("com.android.application")
}

// One version for the site and the app: read it from the repo's package.json.
// 0.0.8-alpha -> versionName "0.0.8-alpha", versionCode 8 (major*10000 + minor*100 + patch),
// so every patch release is a higher versionCode, as Google Play requires.
val appVersion: String = Regex("\"version\"\\s*:\\s*\"([^\"]+)\"")
    .find(rootProject.file("../package.json").readText())!!.groupValues[1]
val appVersionCode: Int = appVersion.substringBefore('-').split('.').map { it.toInt() }
    .let { (major, minor, patch) -> major * 10000 + minor * 100 + patch }

// The upload key lives outside the repo. Point ALLPLATES_KEYSTORE_PROPERTIES at a file with
// storeFile, storePassword, keyAlias and keyPassword. Without it, release builds are unsigned.
val keystoreProps: Properties? = System.getenv("ALLPLATES_KEYSTORE_PROPERTIES")
    ?.let { file(it) }?.takeIf { it.exists() }
    ?.let { f -> Properties().apply { f.inputStream().use { load(it) } } }

android {
    namespace = "com.allplatesinallstates.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.allplatesinallstates.app"
        minSdk = 24
        targetSdk = 36
        versionCode = appVersionCode
        versionName = appVersion
    }

    signingConfigs {
        if (keystoreProps != null) {
            create("upload") {
                storeFile = file(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (keystoreProps != null) signingConfig = signingConfigs.getByName("upload")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    implementation("com.google.androidbrowserhelper:androidbrowserhelper:2.8.0")
}
