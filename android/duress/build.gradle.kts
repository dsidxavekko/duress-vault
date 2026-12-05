// Android library wrapping duress-ffi. Generated sources and native libraries come from
// scripts/build-android.sh and are not committed:
//   src/main/kotlin/uniffi/duress_ffi/duress_ffi.kt   (uniffi-bindgen, Kotlin)
//   src/main/jniLibs/<abi>/libduress_ffi.so           (cargo-ndk)
plugins {
    id("com.android.library")
}

android {
    namespace = "io.duress"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // Keep rules for apps that shrink their release builds with R8 (JNA works by reflection).
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    // UniFFI's Kotlin bindings call the native library through JNA.
    implementation("net.java.dev.jna:jna:5.19.1@aar")

    testImplementation("junit:junit:4.13.2")

    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("junit:junit:4.13.2")
}
