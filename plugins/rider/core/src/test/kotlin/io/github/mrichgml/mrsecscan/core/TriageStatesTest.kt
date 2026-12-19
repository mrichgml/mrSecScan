package io.github.mrichgml.mrsecscan.core

import org.junit.jupiter.api.Assertions.assertEquals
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
}
