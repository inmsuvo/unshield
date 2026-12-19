# Unshield — ProGuard / R8 rules

# Keep everything the on-device protector & PVM need at runtime
-keep class unshield.suvo.app.crypto.** { *; }
-keep class unshield.suvo.app.license.** { *; }
-keep class unshield.suvo.app.ui.** { *; }
-keep class unshield.suvo.app.repack.** { *; }
-keep class unshield.suvo.app.pvm.** { *; }
-keep class unshield.suvo.app.mitm.** { *; }
-keep class unshield.suvo.app.scan.** { *; }

# BlackBox (Bcore) & BlackReflection runtime keep rules
-keep class top.niunaijun.** { *; }
-keep class top.niunaijun.blackreflection.** { *; }
-keep @top.niunaijun.blackreflection.annotation.BClass class * { *; }
-keep @top.niunaijun.blackreflection.annotation.BClassName class * { *; }
-keep @top.niunaijun.blackreflection.annotation.BClassNameNotProcess class * { *; }
-keepclasseswithmembernames class * {
    @top.niunaijun.blackreflection.annotation.BField.* <methods>;
    @top.niunaijun.blackreflection.annotation.BFieldNotProcess.* <methods>;
    @top.niunaijun.blackreflection.annotation.BFieldSetNotProcess.* <methods>;
    @top.niunaijun.blackreflection.annotation.BFieldCheckNotProcess.* <methods>;
    @top.niunaijun.blackreflection.annotation.BMethod.* <methods>;
    @top.niunaijun.blackreflection.annotation.BStaticField.* <methods>;
    @top.niunaijun.blackreflection.annotation.BStaticMethod.* <methods>;
    @top.niunaijun.blackreflection.annotation.BMethodCheckNotProcess.* <methods>;
    @top.niunaijun.blackreflection.annotation.BConstructor.* <methods>;
    @top.niunaijun.blackreflection.annotation.BConstructorNotProcess.* <methods>;
}

-keep class black.** { *; }
-keep class mirror.** { *; }
-keep class me.weishu.** { *; }
-keep class org.lsposed.hiddenapibypass.** { *; }
-dontwarn org.lsposed.hiddenapibypass.**
-keep class android.** { *; }
-keep class com.android.** { *; }
-dontwarn top.niunaijun.**
-dontwarn black.**
-dontwarn mirror.**
-dontwarn me.weishu.**
-dontwarn com.moandjiezana.**

# Native methods
-keepclasseswithmembernames class * {
    native <methods>;
}

# dexlib2 / smali
-keep class org.jf.** { *; }
-dontwarn org.jf.**

# Guava (dexlib2 dependency)
-keep class com.google.common.** { *; }
-dontwarn com.google.common.**
-dontwarn javax.annotation.**
-dontwarn sun.misc.Unsafe

# apksig
-keep class com.android.apksig.** { *; }
-dontwarn com.android.apksig.**

# ARSCLib (reandroid)
-keep class com.reandroid.** { *; }
-dontwarn com.reandroid.**

# Kotlin / Compose
-keep class kotlin.** { *; }
-keep class kotlinx.** { *; }
-dontwarn kotlin.**
-dontwarn kotlinx.**

# AndroidX
-keep class androidx.** { *; }
-dontwarn androidx.**

# Don't obfuscate line numbers for crash logs
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Keep enums
-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
