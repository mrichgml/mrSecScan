package io.github.mrichgml.mrsecscan.core

/** Client-side filters for the findings list. Work on local SARIF and on server results. */
object FindingFilters {
    const val ALL = "all"

    fun apply(
        findings: List<Finding>,
        showTriaged: Boolean,
        severity: String? = null,
        engine: String? = null,
    ): List<Finding> {
        val severityFilter = active(severity)
        val engineFilter = active(engine)
        return findings.filter { finding ->
            (showTriaged || finding.isOpen) &&
                (severityFilter == null || finding.severity.wireName.equals(severityFilter, ignoreCase = true)) &&
                (engineFilter == null || finding.engine == engineFilter)
        }
    }

    fun engines(findings: List<Finding>): List<String> =
        findings.map { it.engine }.filter { it.isNotBlank() }.distinct().sorted()

    private fun active(value: String?): String? =
        value?.trim()?.takeIf { it.isNotEmpty() && !it.equals(ALL, ignoreCase = true) }
}
