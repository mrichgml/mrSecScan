import org.jetbrains.intellij.platform.gradle.IntelliJPlatformType

plugins {
    id("org.jetbrains.kotlin.jvm") version "2.4.0"
    id("org.jetbrains.intellij.platform") version "2.20.1"
}

group = "io.github.mrichgml.mrsecscan"
version = providers.gradleProperty("pluginVersion").get()

kotlin {
    jvmToolchain(25)
}

repositories {
    mavenCentral()
    intellijPlatform {
        defaultRepositories()
    }
}

dependencies {
    implementation(project(":core"))

    intellijPlatform {
        // Rider ships as a multi-OS archive; the installer form is not supported for plugin builds.
        rider(providers.gradleProperty("platformVersion")) { useInstaller = false }
    }
}

intellijPlatform {
    pluginConfiguration {
        version = providers.gradleProperty("pluginVersion")
        ideaVersion {
            sinceBuild = providers.gradleProperty("pluginSinceBuild")
            untilBuild = provider { null }
        }
    }
    pluginVerification {
        ides {
            // Same Rider build the plugin compiles against; the verifier checks every platform API the plugin uses.
            create(IntelliJPlatformType.Rider, providers.gradleProperty("platformVersion")) { useInstaller = false }
        }
    }
    // The plugin is not published to JetBrains Marketplace yet; the zip from buildPlugin is installed from disk.
    buildSearchableOptions = false
    // No GUI forms or @NotNull bytecode instrumentation are used, so skip the extra compiler download.
    instrumentCode = false
}
