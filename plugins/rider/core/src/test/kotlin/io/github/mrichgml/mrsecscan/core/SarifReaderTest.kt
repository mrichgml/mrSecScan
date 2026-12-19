package io.github.mrichgml.mrsecscan.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Path

class SarifReaderTest {
    private val sarif = javaClass.getResource("/cpp.sarif")!!.readText()

    @Test
    fun `reads mrSecScan SARIF with severity, fingerprint and CWE`() {
        val findings = SarifReader.read(sarif)
        assertEquals(4, findings.size)
        val strcpy = findings.single { it.ruleId == "clang-analyzer-security.insecureAPI.strcpy" }
        assertEquals(Severity.HIGH, strcpy.severity)
        assertEquals("clang-tidy", strcpy.engine)
        assertEquals("src/buffers.cpp", strcpy.path)
        assertEquals(7, strcpy.line)
        assertEquals(listOf("CWE-120", "CWE-119"), strcpy.cwes)
        assertTrue(strcpy.fingerprint.length >= 16)
        assertNull(strcpy.id)
        assertEquals(TriageStates.NEW, strcpy.state)
    }

    @Test
    fun `sorts most severe first`() {
        val findings = SarifReader.read(sarif)
        assertEquals(Severity.LOW, findings.last().severity)
        assertEquals("constVariable", findings.last().ruleId)
    }

    @Test
    fun `makes paths relative to the repository root`() {
        val findings = SarifReader.read(sarif, Path.of("/repo"))
        assertTrue(findings.all { it.path == "fixtures/cpp/src/buffers.cpp" }, findings.map { it.path }.toString())
    }

    @Test
    fun `falls back to level and a synthetic fingerprint for other tools`() {
        val other = """
            {"version":"2.1.0","runs":[{"tool":{"driver":{"name":"other"}},"results":[
              {"ruleId":"R1","level":"error","message":{"text":"Bad"},
               "locations":[{"physicalLocation":{"artifactLocation":{"uri":"a\\b.cs"},"region":{"startLine":3}}}]}]}]}
        """.trimIndent()
        val finding = SarifReader.read(other).single()
        assertEquals(Severity.HIGH, finding.severity)
        assertEquals("a/b.cs", finding.path)
        assertEquals("other:R1:a/b.cs:3", finding.fingerprint)
        assertEquals("Bad", finding.title)
    }

    @Test
    fun `tolerates a run without results`() {
        assertEquals(0, SarifReader.read("""{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}}}]}""").size)
    }
}
