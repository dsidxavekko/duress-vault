plugins {
    id("com.android.application") version "9.5.3"
}

android {
    namespace = "io.duress.consumer"
    compileSdk = 36
    defaultConfig { minSdk = 24 }
    // Shrunk without Android's default rules (see rules.pro): the ones inside the AAR must be enough on their own.
    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles("rules.pro")
        }
    }
    lint { checkReleaseBuilds = false }
}

dependencies {
    implementation(files("duress.aar"))
    implementation("net.java.dev.jna:jna:5.19.1@aar")
}
