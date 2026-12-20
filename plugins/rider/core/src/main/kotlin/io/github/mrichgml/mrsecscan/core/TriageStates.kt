package io.github.mrichgml.mrsecscan.core

import java.time.LocalDate

/** Triage states and the rules the server enforces (see docs/server.md), checked here first for a clear message. */
object TriageStates {
    const val NEW = "new"
    const val CONFIRMED = "confirmed"
    const val FALSE_POSITIVE = "false_positive"
    const val WONT_FIX = "wont_fix"
    const val ACCEPTED_RISK = "accepted_risk"
    const val FIXED = "fixed"
    const val REOPENED = "reopened"

    /** States a person can set. `fixed` and `reopened` come only from scans. */
    val MANUAL = listOf(NEW, CONFIRMED, FALSE_POSITIVE, WONT_FIX, ACCEPTED_RISK)

    val OPEN = setOf(NEW, CONFIRMED, REOPENED)

    /** States that may carry a VEX justification: they say the product is not affected. */
    val JUSTIFICATION_STATES = setOf(FALSE_POSITIVE, WONT_FIX, ACCEPTED_RISK)

    fun label(state: String): String = when (state) {
        NEW -> "New"
        CONFIRMED -> "Confirmed"
        FALSE_POSITIVE -> "False positive"
        WONT_FIX -> "Won't fix"
        ACCEPTED_RISK -> "Accepted risk"
        FIXED -> "Fixed"
        REOPENED -> "Reopened"
        else -> state
    }

    /**
     * Returns problems with the request, or an empty list if the server should accept it.
     * [findingKind] is the finding's `kind` when known; a justification is allowed only on `dependency_vuln`.
     */
    fun validate(request: TriageRequest, today: LocalDate, findingKind: String? = null): List<String> {
        val errors = mutableListOf<String>()
        if (request.state !in MANUAL) {
            errors += "State must be one of: ${MANUAL.joinToString()}."
        }
        val needsReason = request.state in setOf(FALSE_POSITIVE, WONT_FIX, ACCEPTED_RISK)
        if (needsReason && request.reason.isNullOrBlank()) {
            errors += "${label(request.state)} needs a reason."
        }
        if (request.state == ACCEPTED_RISK) {
            if (request.expires == null) {
                errors += "Accepted risk needs an expiry date."
            } else if (!request.expires.isAfter(today)) {
                errors += "The expiry date must be in the future."
            }
        }
        val justification = request.justification?.trim()?.takeIf { it.isNotEmpty() }
        if (justification != null) {
            when {
                findingKind != null && findingKind != FindingKinds.DEPENDENCY_VULN ->
                    errors += "A VEX justification applies only to dependency findings."
                justification !in VexJustifications.ALL ->
                    errors += "Justification must be one of: ${VexJustifications.ALL.joinToString()}."
                request.state !in JUSTIFICATION_STATES ->
                    errors += "A VEX justification says why the product is not affected; use it with false positive, won't fix or accepted risk."
            }
        }
        return errors
    }

    /** Drops a justification that does not belong on this finding, so it is never posted for SAST or licence findings. */
    fun forFinding(request: TriageRequest, kind: String): TriageRequest =
        if (kind == FindingKinds.DEPENDENCY_VULN) request.copy(justification = request.justification?.trim()?.takeIf { it.isNotEmpty() })
        else request.copy(justification = null)
}

/** CycloneDX 1.6 `impactAnalysisJustification` values the server accepts on dependency findings. */
object VexJustifications {
    val ALL = listOf(
        "code_not_present",
        "code_not_reachable",
        "requires_configuration",
        "requires_dependency",
        "requires_environment",
        "protected_by_compiler",
        "protected_at_runtime",
        "protected_at_perimeter",
        "protected_by_mitigating_control",
    )
}

object FindingKinds {
    const val DEPENDENCY_VULN = "dependency_vuln"
}

data class TriageRequest(
    val state: String,
    val reason: String?,
    val expires: LocalDate?,
    val justification: String? = null,
)

data class TriageEvent(val fromState: String?, val toState: String, val actor: String, val reason: String?, val at: String)
