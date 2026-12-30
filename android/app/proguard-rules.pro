# JITER Release ProGuard / R8 Rules
-keepattributes SourceFile,LineNumberTable

# Keep all JNI native bridges & every native method name/descriptor intact so
# libjiter_native.so C/C++/Rust symbols bind cleanly under R8 minification.
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}
-keep class com.jiter.app.bridge.NativeEngineBridge { *; }
-keep class com.jiter.app.bridge.NativeEngineBridge$* { *; }
-keep class com.jiter.app.local.LocalTcpNativeBridge { *; }
-keep class com.jiter.app.local.LocalTcpNativeBridge$* { *; }
-keep class com.jiter.app.relay.NativeAeadBridge { *; }
-keep class com.jiter.app.relay.NativeAeadBridge$* { *; }
-keep class com.jiter.app.ttl65.Ttl65NativeBridge { *; }

# Keep custom Android Views inflated via XML layouts (LatencyRingView, LatencySparklineView)
-keep public class com.jiter.app.ui.** {
    public <init>(android.content.Context);
    public <init>(android.content.Context, android.util.AttributeSet);
    public <init>(android.content.Context, android.util.AttributeSet, int);
}

# Keep core adaptive engine & configuration enums/models
-keep class com.jiter.app.engine.** { *; }
-keep class com.jiter.app.config.** { *; }
