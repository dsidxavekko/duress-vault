# Applied to apps that use this library when they shrink their code with R8 (release builds).
# UniFFI's Kotlin bindings call the native library through JNA, which finds classes, methods and structure
# fields by reflection and by name: R8 must neither remove nor rename them.
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }
-keep class uniffi.duress_ffi.** { *; }
# JNA refers to desktop classes that Android does not have.
-dontwarn java.awt.**
