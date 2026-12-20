package io.github.mrichgml.mrsecscan.core

/** Severity names as used on the wire by the CLI and server. Ordered most severe first. */
enum class Severity(val wireName: String) {
    CRITICAL("critical"),
    HIGH("high"),
    MEDIUM("medium"),
    LOW("low"),
    INFO("info");

    companion object {
        fun fromWire(value: String?): Severity =
            entries.firstOrNull { it.wireName.equals(value, ignoreCase = true) } ?: INFO

        /** Fallback for SARIF from other tools, which only has a result level. */
        fun fromSarifLevel(level: String?): Severity = when (level) {
            "error" -> HIGH
            "warning" -> MEDIUM
            "note" -> LOW
            else -> INFO
        }
    }
}

/**
 * One finding as shown in Rider, from either a local SARIF file or the mrSecScan server.
 *
 * [path] is relative to the repository root with forward slashes. [id] is the server's id and is null for local
 * results, which cannot be triaged until they are uploaded.
 */
data class Finding(
    val id: String?,
    val fingerprint: String,
    val engine: String,
    val ruleId: String,
    val title: String,
    val severity: Severity,
    val state: String,
    val kind: String,
    val path: String,
    val line: Int,
    val column: Int? = null,
    val cwes: List<String> = emptyList(),
    val purl: String? = null,
    val fixedVersions: List<String> = emptyList(),
    val stateReason: String? = null,
    val acceptedRiskExpires: String? = null,
    val youTrackIssueId: String? = null,
    /** Server id of the primary finding when another engine reports the same problem (ADR 0014). */
    val duplicateOfId: String? = null,
    /** Optional VEX justification recorded with triage of a dependency finding. */
    val vexJustification: String? = null,
    /** Commit or Perforce changelist that first recorded this finding. */
    val introducedCommit: String? = null,
    /** Commit or Perforce changelist that last marked this finding fixed. */
    val fixedCommit: String? = null,
) {
    val isOpen: Boolean get() = state in TriageStates.OPEN
    val isDependency: Boolean get() = kind == FindingKinds.DEPENDENCY_VULN
}
