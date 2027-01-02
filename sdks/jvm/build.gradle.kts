plugins {
    `java-library`
    `maven-publish`
    signing
    kotlin("jvm") version "1.9.24"
}

group = "io.github.vouch-protocol"
version = "5.1.1"
description = "Vouch Protocol: verifiable identity and signed permissions for AI agents, MCP tools and robots."

repositories { mavenCentral() }

dependencies {
    // JNA loads the native core. The Java SDK (com.vouchprotocol.core.Vouch)
    // calls the cbindgen C ABI; the bundled UniFFI Kotlin binding (vouch_core.kt)
    // uses JNA and kotlinx-coroutines, for Kotlin users who prefer it.
    api("net.java.dev.jna:jna:5.14.0")
    api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.8.1")

    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

java {
    toolchain { languageVersion.set(JavaLanguageVersion.of(21)) }
    withSourcesJar()
    withJavadocJar()
}

// During development the native lib lives in lib/; in the packaged jar it is
// bundled under src/main/resources/<jna-platform>/ so JNA finds it on the
// classpath. Tests point JNA at lib/ explicitly.
tasks.test {
    useJUnitPlatform()
    systemProperty("jna.library.path", file("lib").absolutePath)
    // No test reaches this computer's real OS vault (the Keychain or the
    // Secret Service) unless it asks for the stand-in one. On Windows the
    // vault is DPAPI, which keeps nothing outside the identity file.
    if (System.getenv("VOUCH_TEST_REAL_VAULT") != "1") {
        val windows = System.getProperty("os.name").startsWith("Windows")
        environment("VOUCH_VAULT", if (windows) "dpapi" else "none")
    }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            artifactId = "vouch-core"
            from(components["java"])
            pom {
                name.set("Vouch Protocol JVM SDK")
                description.set("Vouch Protocol: verifiable identity and signed permissions for AI agents, MCP tools and robots.")
                url.set("https://vouch-protocol.org")
                licenses {
                    license {
                        name.set("Apache-2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0")
                    }
                }
                developers {
                    developer {
                        id.set("ramprasad-gaddam")
                        name.set("Ramprasad Anandam Gaddam")
                    }
                }
                scm {
                    url.set("https://github.com/vouch-protocol/vouch")
                    connection.set("scm:git:https://github.com/vouch-protocol/vouch.git")
                }
            }
        }
    }
    repositories {
        maven {
            name = "central"
            // Set centralUrl / centralUsername / centralPassword (Maven Central
            // Portal credentials) in ~/.gradle/gradle.properties to publish.
            url = uri(providers.gradleProperty("centralUrl").getOrElse("https://central.sonatype.com/api/v1/publisher"))
            credentials {
                username = providers.gradleProperty("centralUsername").orNull
                password = providers.gradleProperty("centralPassword").orNull
            }
        }
    }
}

signing {
    // Only sign when a signing key is configured, so local builds and tests do
    // not require GPG keys. Configure signing.keyId / signing.password /
    // signing.secretKeyRingFile (or use-gpg-cmd) to sign for release.
    isRequired = providers.gradleProperty("signing.keyId").isPresent
    sign(publishing.publications["maven"])
}
