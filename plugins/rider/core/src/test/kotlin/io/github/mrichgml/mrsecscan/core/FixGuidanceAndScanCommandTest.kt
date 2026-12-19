package io.github.mrichgml.mrsecscan.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Path

class FixGuidanceAndScanCommandTest {
    private fun finding(kind: String, ruleId: String = "R", fixed: List<String> = emptyList()) = Finding(
        id = null, fingerprint = "fp", engine = "e", ruleId = ruleId, title = "Title.", severity = Severity.HIGH,
        state = "new", kind = kind, path = "a", line = 1, cwes = listOf("CWE-89"), purl = "pkg:nuget/Foo@1.0.0", fixedVersions = fixed,
    )

    @Test
    fun `links CWE ids to MITRE`() {
        assertEquals("https://cwe.mitre.org/data/definitions/89.html", FixGuidance.cweUrl("CWE-89"))
        assertNull(FixGuidance.cweUrl("not a cwe"))
    }

    @Test
    fun `dependency guidance names the fixed version and the advisory`() {
        val f = finding("dependency_vuln", "GHSA-xxxx-yyyy-zzzz", listOf("1.2.3"))
        assertTrue(FixGuidance.summary(f).contains("Upgrade to 1.2.3"))
        assertEquals("https://osv.dev/vulnerability/GHSA-xxxx-yyyy-zzzz", FixGuidance.advisoryUrl(f))
        assertNull(FixGuidance.advisoryUrl(finding("sast")))
    }

    @Test
    fun `builds the local scan command`() {
        val command = ScanCommand.build("mrsecscan", Path.of("/src"), Path.of("/tmp/out.sarif"), listOf("cppcheck", "opengrep"))
        assertEquals(listOf("mrsecscan", "scan", "/src", "--output", "/tmp/out.sarif", "--no-teamcity", "--engines", "cppcheck,opengrep"), command)
        assertTrue(ScanCommand.succeeded(1))
        assertFalse(ScanCommand.succeeded(2))
    }
}
