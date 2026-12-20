package io.github.mrichgml.mrsecscan.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class FindingFiltersTest {
    private fun finding(
        fingerprint: String,
        severity: Severity = Severity.HIGH,
        engine: String = "cppcheck",
        state: String = "new",
    ) = Finding(
        id = null, fingerprint = fingerprint, engine = engine, ruleId = "r", title = "t", severity = severity,
        state = state, kind = "sast", path = "a.cpp", line = 1,
    )

    private val findings = listOf(
        finding("open-high", Severity.HIGH, "cppcheck"),
        finding("open-low", Severity.LOW, "opengrep"),
        finding("triaged-high", Severity.HIGH, "cppcheck", "false_positive"),
        finding("fixed-medium", Severity.MEDIUM, "roslyn", "fixed"),
    )

    @Test
    fun `hides triaged findings unless asked`() {
        assertEquals(listOf("open-high", "open-low"), FindingFilters.apply(findings, showTriaged = false).map { it.fingerprint })
        assertEquals(4, FindingFilters.apply(findings, showTriaged = true).size)
    }

    @Test
    fun `filters by severity and by engine`() {
        assertEquals(
            listOf("open-high"),
            FindingFilters.apply(findings, showTriaged = false, severity = "high").map { it.fingerprint },
        )
        assertEquals(
            listOf("open-low"),
            FindingFilters.apply(findings, showTriaged = false, engine = "opengrep").map { it.fingerprint },
        )
        assertEquals(
            listOf("open-high", "triaged-high"),
            FindingFilters.apply(findings, showTriaged = true, severity = "HIGH", engine = "cppcheck").map { it.fingerprint },
        )
    }

    @Test
    fun `treats all as no filter and lists engines`() {
        assertEquals(2, FindingFilters.apply(findings, showTriaged = false, severity = FindingFilters.ALL, engine = "all").size)
        assertEquals(listOf("cppcheck", "opengrep", "roslyn"), FindingFilters.engines(findings))
    }
}
