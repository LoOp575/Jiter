plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.jiter.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.jiter.app"
        minSdk = 29
        targetSdk = 35
        versionCode = 12
        versionName = "1.0.0"

        val defaultControlUrl = (
            (project.findProperty("jiterControlPlaneUrl") as String?)
                ?: System.getenv("JITER_CONTROL_PLANE_URL")
            )
            ?.trim()
            ?.replace("\"", "")
            ?.takeIf { it.isNotEmpty() }
            ?: "https://jiter-control-plane-two.vercel.app"
        val defaultControlKey = (
            (project.findProperty("jiterControlPlaneAppKey") as String?)
                ?: System.getenv("JITER_CONTROL_PLANE_APP_KEY")
            )
            ?.trim()
            ?.replace("\"", "")
            ?: ""
        buildConfigField("String", "DEFAULT_CONTROL_PLANE_URL", "\"$defaultControlUrl\"")
        buildConfigField("String", "DEFAULT_CONTROL_PLANE_APP_KEY", "\"$defaultControlKey\"")

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    signingConfigs {
        create("release") {
            val keystorePath = (
                (project.findProperty("jiterKeystorePath") as String?)
                    ?: System.getenv("JITER_KEYSTORE_PATH")
                )?.trim()
            if (!keystorePath.isNullOrEmpty() && file(keystorePath).exists()) {
                storeFile = file(keystorePath)
                storePassword = (
                    (project.findProperty("jiterKeystorePassword") as String?)
                        ?: System.getenv("JITER_KEYSTORE_PASSWORD")
                    )?.trim() ?: ""
                keyAlias = (
                    (project.findProperty("jiterKeyAlias") as String?)
                        ?: System.getenv("JITER_KEY_ALIAS")
                    )?.trim() ?: ""
                keyPassword = (
                    (project.findProperty("jiterKeyPassword") as String?)
                        ?: System.getenv("JITER_KEY_PASSWORD")
                    )?.trim() ?: ""
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            val relSigning = signingConfigs.getByName("release")
            if (relSigning.storeFile != null) {
                signingConfig = relSigning
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        buildConfig = true
    }

    packaging {
        resources {
            excludes += setOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "META-INF/DEPENDENCIES",
            )
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("com.google.android.material:material:1.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    testImplementation("junit:junit:4.13.2")
}
