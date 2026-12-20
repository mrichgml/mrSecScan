package io.github.mrichgml.mrsecscan.core

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.time.LocalDate

class ServerException(message: String, val status: Int? = null) : Exception(message)

data class ServerProject(val id: String, val name: String, val defaultBranch: String, val youTrackProject: String?)

/**
 * Talks to the mrSecScan server API (docs/server.md) with an `X-Api-Key`. Calls block, so the plugin runs them on
 * a background thread. The key is only sent over https, except to localhost or when [allowHttp] is set, matching
 * the CLI's `upload` rule.
 */
class ServerClient(
    baseUrl: String,
    private val apiKey: String,
    allowHttp: Boolean = false,
    private val http: HttpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15)).build(),
) {
    private val base: URI = URI(baseUrl.trim().trimEnd('/') + "/")

    init {
        require(base.scheme == "https" || (base.scheme == "http" && (allowHttp || isLocal(base.host)))) {
            "The server URL must be https://, so the API key is never sent in clear text. Plain http is allowed for localhost, or when 'Allow http' is ticked."
        }
        require(apiKey.isNotBlank()) { "An API key is needed. Set it in Settings | Tools | mrSecScan." }
    }

    fun projects(): List<ServerProject> =
        getArray("api/projects").map { it.asJsonObject }.map {
            ServerProject(it.string("id")!!, it.string("name") ?: "", it.string("defaultBranch") ?: "main", it.string("youTrackProject"))
        }

    /** Fetches findings page by page (the server returns at most 500 a call), most severe first. */
    fun findings(
        projectId: String,
        state: String? = "open",
        pageSize: Int = 500,
        limit: Int = 5000,
        includeDuplicates: Boolean = false,
    ): List<Finding> {
        val all = mutableListOf<Finding>()
        while (all.size < limit) {
            val query = buildString {
                append("skip=").append(all.size).append("&take=").append(pageSize)
                if (state != null) append("&state=").append(encode(state))
                if (includeDuplicates) append("&includeDuplicates=true")
            }
            val page = getArray("api/projects/${encode(projectId)}/findings?$query").map { toFinding(it.asJsonObject) }
            all += page
            if (page.size < pageSize) break
        }
        return all
    }

    fun triage(findingId: String, request: TriageRequest): Finding {
        val body = JsonObject().apply {
            addProperty("state", request.state)
            addProperty("reason", request.reason)
            addProperty("expires", request.expires?.toString())
            request.justification?.takeIf { it.isNotBlank() }?.let { addProperty("justification", it) }
        }
        val response = send(
            HttpRequest.newBuilder(base.resolve("api/findings/${encode(findingId)}/triage"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString())),
        )
        return toFinding(JsonParser.parseString(response).asJsonObject)
    }

    fun history(findingId: String): List<TriageEvent> =
        getArray("api/findings/${encode(findingId)}/history").map { it.asJsonObject }.map {
            TriageEvent(it.string("fromState"), it.string("toState") ?: "", it.string("actor") ?: "", it.string("reason"), it.string("at") ?: "")
        }

    private fun getArray(path: String): JsonArray {
        val text = send(HttpRequest.newBuilder(base.resolve(path)).GET())
        val element = JsonParser.parseString(text)
        if (!element.isJsonArray) throw ServerException("Unexpected response from $path")
        return element.asJsonArray
    }

    private fun send(builder: HttpRequest.Builder): String {
        val request = builder.header("X-Api-Key", apiKey).header("Accept", "application/json").timeout(Duration.ofSeconds(60)).build()
        val response = http.send(request, HttpResponse.BodyHandlers.ofString())
        val status = response.statusCode()
        if (status in 200..299) return response.body()
        throw ServerException(errorMessage(status, response.body()), status)
    }

    companion object {
        internal fun isLocal(host: String?): Boolean = host in setOf("localhost", "127.0.0.1", "::1", "[::1]")

        private fun encode(value: String): String = URLEncoder.encode(value, Charsets.UTF_8)

        internal fun errorMessage(status: Int, body: String): String {
            val detail = runCatching {
                val json = JsonParser.parseString(body).asJsonObject
                json.obj("errors")?.entrySet()?.flatMap { (_, v) -> v.asJsonArray.map { it.asString } }?.joinToString(" ")
                    ?: json.string("error") ?: json.string("detail") ?: json.string("title")
            }.getOrNull()
            return when (status) {
                401, 403 -> "The server refused the API key (HTTP $status)."
                404 -> "Not found on the server (HTTP 404). Check the project id."
                else -> "Server error (HTTP $status)" + (detail?.let { ": $it" } ?: ".")
            }
        }

        internal fun toFinding(json: JsonObject): Finding = Finding(
            id = json.string("id"),
            fingerprint = json.string("fingerprint") ?: "",
            engine = json.string("engine") ?: "",
            ruleId = json.string("ruleId") ?: "",
            title = json.string("title") ?: "",
            severity = Severity.fromWire(json.string("severity")),
            state = json.string("state") ?: TriageStates.NEW,
            kind = json.string("kind") ?: "sast",
            path = json.string("path") ?: "",
            line = json.int("line") ?: 1,
            cwes = json.strings("cwes"),
            purl = json.string("purl"),
            stateReason = json.string("stateReason"),
            acceptedRiskExpires = json.string("acceptedRiskExpires"),
            youTrackIssueId = json.string("youTrackIssueId"),
            duplicateOfId = json.string("duplicateOfId"),
            vexJustification = json.string("vexJustification"),
            introducedCommit = json.string("introducedCommit"),
            fixedCommit = json.string("fixedCommit"),
        )
    }
}

/** Today's date for triage validation; a function so tests can pass their own. */
fun today(): LocalDate = LocalDate.now()
