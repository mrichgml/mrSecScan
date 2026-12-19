package io.github.mrichgml.mrsecscan.core

/**
 * Combines a local scan with what the server knows. Local results are the truth for what is in the code now;
 * the server adds the id (so the finding can be triaged) and the triage state, matched by fingerprint.
 */
object FindingMerger {
    fun merge(local: List<Finding>, server: List<Finding>): List<Finding> {
        val byFingerprint = server.associateBy { it.fingerprint }
        return local.map { finding ->
            val known = byFingerprint[finding.fingerprint] ?: return@map finding
            finding.copy(
                id = known.id,
                // A finding the server thinks is fixed but that the local scan still sees is open again.
                state = if (known.state == TriageStates.FIXED) TriageStates.REOPENED else known.state,
                stateReason = known.stateReason,
                acceptedRiskExpires = known.acceptedRiskExpires,
                youTrackIssueId = known.youTrackIssueId,
            )
        }
    }
}
