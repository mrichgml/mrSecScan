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

    /** Returns problems with the request, or an empty list if the server should accept it. */
    fun validate(request: TriageRequest, today: LocalDate): List<String> {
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
        return errors
    }
}

data class TriageRequest(val state: String, val reason: String?, val expires: LocalDate?)

data class TriageEvent(val fromState: String?, val toState: String, val actor: String, val reason: String?, val at: String)
