package io.github.mrichgml.mrsecscan.core

import com.sun.net.httpserver.HttpServer
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.net.InetSocketAddress
import java.time.LocalDate

class ServerClientTest {
    private val requests = mutableListOf<String>()
    private val bodies = mutableListOf<String>()
    private val keys = mutableListOf<String?>()
    private var findingsPages = ArrayDeque<String>()
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        createContext("/") { exchange ->
            requests += "${exchange.requestMethod} ${exchange.requestURI}"
            keys += exchange.requestHeaders.getFirst("X-Api-Key")
            bodies += exchange.requestBody.readAllBytes().decodeToString()
            val path = exchange.requestURI.path
            val (status, body) = when {
                exchange.requestHeaders.getFirst("X-Api-Key") != "key" -> 401 to "{}"
                path == "/api/projects" -> 200 to """[{"id":"p1","name":"App","defaultBranch":"main","youTrackProject":"SEC"}]"""
                path.endsWith("/findings") -> 200 to findingsPages.removeFirst()
                path.endsWith("/triage") && bodies.last().contains("\"fixed\"") ->
                    400 to """{"errors":{"state":["State must be one of the manual states."]}}"""
                path.endsWith("/triage") -> 200 to finding("f1", "false_positive")
                path.endsWith("/history") -> 200 to """[{"fromState":"new","toState":"confirmed","actor":"youtrack","reason":null,"at":"2026-12-19T10:00:00Z"}]"""
                else -> 404 to "{}"
            }
            val bytes = body.toByteArray()
            exchange.sendResponseHeaders(status, bytes.size.toLong())
            exchange.responseBody.use { it.write(bytes) }
        }
        start()
    }
    private val url = "http://localhost:${server.address.port}"

    @AfterEach
    fun stop() = server.stop(0)

    private fun finding(id: String, state: String) =
        """{"id":"$id","projectId":"p1","fingerprint":"fp-$id","kind":"sast","engine":"cppcheck","ruleId":"nullPointer",
           "title":"Null pointer","severity":"high","state":"$state","stateReason":null,"acceptedRiskExpires":null,
           "path":"src/a.cpp","line":12,"cwes":["CWE-476"],"purl":null,"youTrackIssueId":"SEC-7",
           "vexJustification":"code_not_reachable","introducedCommit":"1001","fixedCommit":"1003"}"""

    @Test
    fun `lists projects with the API key`() {
        val projects = ServerClient(url, "key").projects()
        assertEquals("App", projects.single().name)
        assertEquals("SEC", projects.single().youTrackProject)
        assertEquals("key", keys.single())
    }

    @Test
    fun `pages through open findings`() {
        findingsPages += "[${finding("a", "new")},${finding("b", "confirmed")}]"
        findingsPages += "[${finding("c", "reopened")}]"
        val findings = ServerClient(url, "key").findings("p1", pageSize = 2)
        assertEquals(listOf("a", "b", "c"), findings.map { it.id })
        assertEquals("GET /api/projects/p1/findings?skip=2&take=2&state=open", requests.last())
        ServerClient(url, "key").also { findingsPages += "[]" }.findings("p1", state = null, includeDuplicates = true)
        assertEquals("GET /api/projects/p1/findings?skip=0&take=500&includeDuplicates=true", requests.last())
        assertEquals(Severity.HIGH, findings.first().severity)
        assertEquals("SEC-7", findings.first().youTrackIssueId)
        assertEquals("code_not_reachable", findings.first().vexJustification)
        assertEquals("1001", findings.first().introducedCommit)
        assertEquals("1003", findings.first().fixedCommit)
        assertTrue(findings.all { it.isOpen })
    }

    @Test
    fun `sends triage and returns the updated finding`() {
        val updated = ServerClient(url, "key").triage("f1", TriageRequest("false_positive", "Guarded above", null))
        assertEquals("false_positive", updated.state)
        assertTrue(bodies.last().contains("\"reason\":\"Guarded above\""))
        assertFalse(bodies.last().contains("justification"))
    }

    @Test
    fun `sends a VEX justification with triage when one is given`() {
        ServerClient(url, "key").triage(
            "f1",
            TriageRequest("false_positive", "Not reachable", null, "code_not_reachable"),
        )
        assertTrue(bodies.last().contains("\"justification\":\"code_not_reachable\""))
        assertEquals("code_not_reachable", ServerClient(url, "key").triage("f1", TriageRequest("false_positive", "Not reachable", null, "code_not_reachable")).vexJustification)
    }

    @Test
    fun `reports validation errors from the server`() {
        val error = assertThrows<ServerException> {
            ServerClient(url, "key").triage("f1", TriageRequest("fixed", null, LocalDate.of(2027, 1, 1)))
        }
        assertEquals(400, error.status)
        assertTrue(error.message!!.contains("manual states"))
    }

    @Test
    fun `explains a refused key`() {
        val error = assertThrows<ServerException> { ServerClient(url, "wrong").projects() }
        assertEquals(401, error.status)
    }

    @Test
    fun `reads triage history`() {
        assertEquals("youtrack", ServerClient(url, "key").history("f1").single().actor)
    }

    @Test
    fun `refuses plain http to a remote host unless allowed`() {
        assertThrows<IllegalArgumentException> { ServerClient("http://scan.example.com", "key") }
        ServerClient("http://scan.example.com", "key", allowHttp = true)
        ServerClient("https://scan.example.com", "key")
    }
}
