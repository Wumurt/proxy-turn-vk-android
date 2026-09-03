import java.util.Properties
import org.gradle.api.tasks.Exec

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    val targetAbis = providers.gradleProperty("targetAbis")
        .orNull
        ?.split(',')
        ?.map { it.trim() }
        ?.filter { it.isNotEmpty() }
        ?.ifEmpty { null }
        ?: listOf("arm64-v8a", "armeabi-v7a", "x86_64")

    namespace = "com.wdtt.client"   
    compileSdk = 35
    
    defaultConfig {
        minSdk = 28
        targetSdk = 35
        versionCode = 42
        versionName = "1.4.4"

        // Серверный бинарник не лежит в APK — он скачивается из релиза и
        // сверяется с этой суммой. Пусто (обычная локальная сборка) = деплой
        // выключен: подписывать чужой исполняемый файл нечем.
        // Задаётся из CI: -PserverSha256=<64 hex>. Необязательный -PserverUrl
        // позволяет при отладке указать любой адрес вместо релизного.
        buildConfigField(
            "String",
            "SERVER_SHA256",
            "\"" + (providers.gradleProperty("serverSha256").orNull ?: "").trim().lowercase() + "\"",
        )
        buildConfigField(
            "String",
            "SERVER_URL",
            "\"" + (providers.gradleProperty("serverUrl").orNull ?: "").trim() + "\"",
        )

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables {
            useSupportLibrary = true
        }

    }

    // ══ Сборки ══
    // full — полное приложение (qWDTT): вкладка «Серверы», деплой на VPS, админ-панель.
    // lite — клиент (qWDTT Client): только подключение. Админ-поверхность вырезана на
    //        этапе компиляции (ADMIN_UI = false), включить её из приложения нечем.
    // applicationId разный, поэтому обе сборки ставятся на телефон рядом.
    flavorDimensions += "audience"

    productFlavors {
        create("full") {
            dimension = "audience"
            applicationId = "net.qwdtt.client"
            buildConfigField("boolean", "ADMIN_UI", "true")
            resValue("string", "app_name", "qWDTT")
            resValue("string", "widget_label", "qWDTT Туннель")
        }
        create("lite") {
            dimension = "audience"
            applicationId = "net.qwdtt.client.lite"
            buildConfigField("boolean", "ADMIN_UI", "false")
            resValue("string", "app_name", "qWDTT Client")
            resValue("string", "widget_label", "qWDTT Client Туннель")
        }
    }

    splits {
        abi {
            isEnable = true
            reset()
            include(*targetAbis.toTypedArray())
            isUniversalApk = targetAbis.size > 1
        }
    }

    val localProperties = Properties()
    val localPropertiesFile = rootProject.file("local.properties")
    if (localPropertiesFile.exists()) {
        localProperties.load(localPropertiesFile.inputStream())
    }

    signingConfigs {
        create("release") {
            val keyFile = localProperties.getProperty("KEYSTORE_FILE")
            if (keyFile != null) {
                // Резолвим путь: если начинается с "..", берём от корня проекта
                val resolvedFile = if (keyFile.startsWith("..")) {
                    // ../release.keystore -> корень проекта / release.keystore
                    file(rootDir.resolve(keyFile.substring(3)))
                } else {
                    file(keyFile)
                }
                if (resolvedFile.exists()) {
                    storeFile = resolvedFile
                    storePassword = localProperties.getProperty("KEYSTORE_PASSWORD")
                    keyAlias = localProperties.getProperty("KEY_ALIAS")
                    keyPassword = localProperties.getProperty("KEY_PASSWORD")
                } else {
                    println("WARNING: Keystore file not found: $keyFile (resolved: ${resolvedFile.absolutePath})")
                }
            }
            enableV1Signing = true
            enableV2Signing = true
            enableV3Signing = true
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            val keyFile = localProperties.getProperty("KEYSTORE_FILE")
            val resolvedFile = if (keyFile != null && keyFile.startsWith("..")) {
                file(rootDir.resolve(keyFile.substring(3)))
            } else if (keyFile != null) {
                file(keyFile)
            } else null
            
            if (resolvedFile != null && resolvedFile.exists()) {
                signingConfig = signingConfigs.getByName("release")
                println("✅ Signing config applied: ${resolvedFile.absolutePath}")
            } else {
                println("⚠️ WARNING: Keystore not found, using debug signing")
                println("   Looked for: ${resolvedFile?.absolutePath ?: keyFile}")
            }
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "/META-INF/INDEX.LIST"
            excludes += "/META-INF/DEPENDENCIES"
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
        // resValue в productFlavors (app_name / widget_label) — в AGP 9 фича выключена по умолчанию
        resValues = true
    }

    lint {
        checkReleaseBuilds = false
        abortOnError = false
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets {
        getByName("main") {
            jniLibs.setSrcDirs(listOf("src/main/jniLibs"))
        }
    }

    testOptions {
        unitTests {
            // Нужно Robolectric: без ресурсов он не поднимет Application и
            // не отдаст Context.
            isIncludeAndroidResources = true
        }
    }
}

// Юнит-тесты гоняем на той же Java, что и CI (17). Без этого локальный прогон
// идёт на системной JDK — а Robolectric инструментирует байт-код и спотыкается
// о классы новее, чем понимает его ASM. Расхождение «у меня работает» тут
// стоит дороже, чем явное закрепление версии.
tasks.withType<Test>().configureEach {
    javaLauncher.set(
        javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(17)) }
    )
}

tasks.register<Exec>("buildNativeLibs") {
    group = "build"
    description = "Build Go client binaries for Android ABIs and copy them into app/src/main/jniLibs"
    workingDir = rootDir
    commandLine("bash", rootDir.resolve("scripts/build-native-libs.sh").absolutePath)
    environment(
        "TARGET_ABIS",
        providers.gradleProperty("targetAbis").orNull?.replace(',', ' ')
            ?: "arm64-v8a armeabi-v7a x86_64",
    )
}

// Собирает серверный бинарник в build/, а НЕ в assets приложения: в APK он
// больше не попадает. Публикуется отдельным файлом релиза, приложение скачивает
// его оттуда. Намеренно не подключён к preBuild — сборке APK он не нужен.
tasks.register<Exec>("buildServerBinary") {
    group = "build"
    description = "Build the Linux server binary into build/server (published as a release asset)"
    workingDir = rootDir
    environment("GOOS", "linux")
    environment("GOARCH", "amd64")
    environment("CGO_ENABLED", "0")
    val output = layout.buildDirectory.file("server/wdtt-server-linux-amd64")
    outputs.file(output)
    doFirst { output.get().asFile.parentFile.mkdirs() }
    commandLine(
        "go",
        "build",
        "-trimpath",
        "-ldflags=-s -w",
        "-o",
        output.get().asFile.absolutePath,
        "./server",
    )
}

tasks.named("preBuild").configure {
    dependsOn("buildNativeLibs")
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material:material")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.datastore:datastore-preferences:1.1.1")
    implementation("com.wireguard.android:tunnel:1.0.20230706")
    // SSH-деплой есть только в полной сборке
    // (строковая нотация: аксессор fullImplementation генерируется только
    //  для флейворов, объявленных вне этого же скрипта)
    "fullImplementation"("com.github.mwiede:jsch:0.2.16")
    implementation("com.google.android.gms:play-services-code-scanner:16.1.0")
    implementation("com.google.zxing:core:3.5.3")
    implementation("androidx.webkit:webkit:1.12.1")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")

    testImplementation("junit:junit:4.13.2")
    // Robolectric поднимает Android в JVM: код, которому нужен Context
    // (сторы на DataStore, загрузка обновлений), проверяется без эмулятора.
    testImplementation("org.robolectric:robolectric:4.14.1")
    testImplementation("androidx.test:core:1.6.1")
    // Виртуальное время: watchdog ждёт минутами, тест не должен.
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.7.3")
}
