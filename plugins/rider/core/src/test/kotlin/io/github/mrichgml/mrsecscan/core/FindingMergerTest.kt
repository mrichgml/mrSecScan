package io.github.mrichgml.mrsecscan.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class FindingMergerTest {
    private fun finding(fp: String, id: String? = null, state: String = "new") = Finding(
        id = id, fingerprint = fp, engine = "e", ruleId = "r", title = "t", severity = Severity.HIGH,
        state = state, kind = "sast", path = "a.cs", line = 1,
    )

    @Test
    fun `takes id and triage state from the server by fingerprint`() {
        val merged = FindingMerger.merge(
            listOf(finding("a"), finding("b"), finding("c")),
            listOf(
                finding("a", "id-a", "false_positive").copy(stateReason = "guarded", youTrackIssueId = "SEC-1", kind = "dependency_vuln", vexJustification = "code_not_reachable", introducedCommit = "1001", fixedCommit = "1003"),
                finding("c", "id-c", "fixed"),
            ),
        )
        assertEquals("id-a", merged[0].id)
        assertEquals("false_positive", merged[0].state)
        assertEquals("guarded", merged[0].stateReason)
        assertEquals("SEC-1", merged[0].youTrackIssueId)
        assertEquals("dependency_vuln", merged[0].kind)
        assertEquals("code_not_reachable", merged[0].vexJustification)
        assertEquals("1001", merged[0].introducedCommit)
        assertEquals("1003", merged[0].fixedCommit)
        assertNull(merged[1].id)
        assertEquals("new", merged[1].state)
        assertEquals("reopened", merged[2].state)
    }

    @Test
    fun `leaves out findings the server groups as duplicates`() {
        val merged = FindingMerger.merge(
            listOf(finding("a"), finding("b")),
            listOf(finding("a", "id-a"), finding("b", "id-b").copy(duplicateOfId = "id-a")),
        )
        assertEquals(listOf("a"), merged.map { it.fingerprint })
    }
}
