plugins {
    id("com.android.application") version "9.5.3"
}

android {
    namespace = "io.duress.consumer"
    compileSdk = 36
    defaultConfig { minSdk = 24 }
}

dependencies {
    implementation(files("duress.aar"))
    implementation("net.java.dev.jna:jna:5.19.1@aar")
}
