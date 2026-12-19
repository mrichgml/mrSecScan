package io.github.mrichgml.mrsecscan.core

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.net.URI
import java.nio.file.Path

/**
 * Reads SARIF 2.1.0 as written by `mrsecscan scan`. Results from other tools are accepted too: without the
 * mrSecScan properties the severity falls back to the result level and the fingerprint to rule, path and line.
 */
object SarifReader {
    const val FINGERPRINT_KEY = "mrSecScan/v1"

    /** @param repositoryRoot used to make absolute `file:` URIs relative, so paths match the server's. */
    fun read(json: String, repositoryRoot: Path? = null): List<Finding> {
        val root = JsonParser.parseString(json).asJsonObject
        val findings = mutableListOf<Finding>()
        for (run in root.array("runs")) {
            val runObject = run.asJsonObject
            val engine = runObject.obj("tool")?.obj("driver")?.string("name") ?: "unknown"
            val baseUris = runObject.obj("originalUriBaseIds")
            for (result in runObject.array("results")) {
                findings += toFinding(result.asJsonObject, engine, baseUris, repositoryRoot)
            }
        }
        return findings.sortedWith(compareBy<Finding> { it.severity.ordinal }.thenBy { it.path }.thenBy { it.line })
    }

    private fun toFinding(result: JsonObject, engine: String, baseUris: JsonObject?, repositoryRoot: Path?): Finding {
        val properties = result.obj("properties")
        val physical = result.array("locations").firstOrNull()?.asJsonObject?.obj("physicalLocation")
        val artifact = physical?.obj("artifactLocation")
        val region = physical?.obj("region")
        val path = artifact?.let { resolvePath(it, baseUris, repositoryRoot) } ?: ""
        val line = region?.int("startLine") ?: 1
        val ruleId = result.string("ruleId") ?: "unknown"
        val severity = properties?.string("severity")?.let(Severity::fromWire)
            ?: Severity.fromSarifLevel(result.string("level"))
        val fingerprint = result.obj("partialFingerprints")?.string(FINGERPRINT_KEY)
            ?: "$engine:$ruleId:$path:$line"
        return Finding(
            id = null,
            fingerprint = fingerprint,
            engine = properties?.string("engine") ?: engine,
            ruleId = ruleId,
            title = result.obj("message")?.string("text") ?: ruleId,
            severity = severity,
            state = TriageStates.NEW,
            kind = properties?.string("kind") ?: "sast",
            path = path,
            line = line,
            column = region?.int("startColumn"),
            cwes = properties?.strings("cwe").orEmpty(),
            purl = properties?.string("purl"),
            fixedVersions = properties?.strings("fixedVersions").orEmpty(),
        )
    }

    private fun resolvePath(artifact: JsonObject, baseUris: JsonObject?, repositoryRoot: Path?): String? {
        val uri = artifact.string("uri") ?: return null
        val baseId = artifact.string("uriBaseId")
        val absolute = when {
            uri.startsWith("file:") -> uri
            baseId != null -> baseUris?.obj(baseId)?.string("uri")?.let { base -> base.trimEnd('/') + "/" + uri }
            else -> null
        }
        if (absolute == null || repositoryRoot == null) {
            return uri.replace('\\', '/').removePrefix("./")
        }
        return runCatching {
            val file = Path.of(URI(absolute)).normalize()
            val rootPath = repositoryRoot.toAbsolutePath().normalize()
            if (file.startsWith(rootPath)) rootPath.relativize(file).toString().replace('\\', '/') else uri
        }.getOrDefault(uri)
    }
}

internal fun JsonObject.obj(name: String): JsonObject? = get(name)?.takeIf { it.isJsonObject }?.asJsonObject

internal fun JsonObject.array(name: String): JsonArray = get(name)?.takeIf { it.isJsonArray }?.asJsonArray ?: JsonArray()

internal fun JsonObject.string(name: String): String? = get(name)?.takeIf { it.isJsonPrimitive }?.asString

internal fun JsonObject.int(name: String): Int? =
    get(name)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asInt

internal fun JsonObject.strings(name: String): List<String> =
    array(name).filter(JsonElement::isJsonPrimitive).map(JsonElement::getAsString)
