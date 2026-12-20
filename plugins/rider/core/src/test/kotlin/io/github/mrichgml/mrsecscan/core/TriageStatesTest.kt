package io.github.mrichgml.mrsecscan.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.time.LocalDate

class TriageStatesTest {
    private val today = LocalDate.of(2026, 12, 19)

    @Test
    fun `confirmed needs nothing else`() {
        assertTrue(TriageStates.validate(TriageRequest("confirmed", null, null), today).isEmpty())
    }

    @Test
    fun `false positive and won't fix need a reason`() {
        assertEquals(1, TriageStates.validate(TriageRequest("false_positive", " ", null), today).size)
        assertEquals(1, TriageStates.validate(TriageRequest("wont_fix", null, null), today).size)
        assertTrue(TriageStates.validate(TriageRequest("wont_fix", "Test code only", null), today).isEmpty())
    }

    @Test
    fun `accepted risk needs a reason and a future expiry`() {
        assertEquals(2, TriageStates.validate(TriageRequest("accepted_risk", null, null), today).size)
        assertEquals(1, TriageStates.validate(TriageRequest("accepted_risk", "Mitigated by WAF", today), today).size)
        assertTrue(TriageStates.validate(TriageRequest("accepted_risk", "Mitigated by WAF", today.plusDays(30)), today).isEmpty())
    }

    @Test
    fun `fixed and reopened are set only by scans`() {
        assertEquals(1, TriageStates.validate(TriageRequest("fixed", null, null), today).size)
        assertEquals(1, TriageStates.validate(TriageRequest("reopened", null, null), today).size)
    }

    @Test
    fun `accepts an optional VEX justification on a dependency finding`() {
        assertTrue(
            TriageStates.validate(
                TriageRequest("false_positive", "zipObjectDeep is never called", null, "code_not_reachable"),
                today,
                FindingKinds.DEPENDENCY_VULN,
            ).isEmpty(),
        )
        assertTrue(
            TriageStates.validate(
                TriageRequest("accepted_risk", "Internal tool only", today.plusDays(30), "protected_at_perimeter"),
                today,
                FindingKinds.DEPENDENCY_VULN,
            ).isEmpty(),
        )
        assertTrue(TriageStates.validate(TriageRequest("wont_fix", "Legacy", null), today, FindingKinds.DEPENDENCY_VULN).isEmpty())
    }

    @Test
    fun `rejects a justification that the server would refuse`() {
        val unknown = TriageStates.validate(TriageRequest("false_positive", "x", null, "because"), today, FindingKinds.DEPENDENCY_VULN)
        assertEquals(1, unknown.size)
        assertTrue(unknown.single().startsWith("Justification must be one of"))

        val wrongState = TriageStates.validate(TriageRequest("confirmed", null, null, "code_not_present"), today, FindingKinds.DEPENDENCY_VULN)
        assertEquals(1, wrongState.size)
        assertTrue(wrongState.single().contains("not affected"))

        val sast = TriageStates.validate(TriageRequest("false_positive", "x", null, "code_not_reachable"), today, "sast")
        assertEquals(listOf("A VEX justification applies only to dependency findings."), sast)
    }

    @Test
    fun `drops a justification that does not belong on the finding`() {
        val request = TriageRequest("false_positive", "guarded", null, " code_not_reachable ")
        assertEquals("code_not_reachable", TriageStates.forFinding(request, FindingKinds.DEPENDENCY_VULN).justification)
        assertNull(TriageStates.forFinding(request, "sast").justification)
        assertNull(TriageStates.forFinding(request.copy(justification = "  "), FindingKinds.DEPENDENCY_VULN).justification)
    }
}
