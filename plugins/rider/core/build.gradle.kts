// Plain Kotlin library with no IntelliJ dependencies, so it builds and tests without the Rider SDK.
plugins {
    id("org.jetbrains.kotlin.jvm")
}

kotlin {
    jvmToolchain(21)
}

repositories {
    mavenCentral()
}

dependencies {
    // Provided by the IDE at run time (the IntelliJ Platform bundles Gson); never bundled.
    compileOnly("com.google.code.gson:gson:2.13.2")
    compileOnly("org.jetbrains.kotlin:kotlin-stdlib")

    testImplementation("com.google.code.gson:gson:2.13.2")
    testImplementation("org.jetbrains.kotlin:kotlin-stdlib")
    testImplementation("org.junit.jupiter:junit-jupiter:5.13.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.13.4")
}

tasks.test {
    useJUnitPlatform()
}
