package io.github.mrichgml.mrsecscan.core

/** Builds the "how to fix" text shown for a finding. Uses only public, open references (MITRE CWE, OSV). */
object FixGuidance {
    fun cweUrl(cwe: String): String? =
        Regex("""CWE-(\d+)""", RegexOption.IGNORE_CASE).find(cwe)?.groupValues?.get(1)
            ?.let { "https://cwe.mitre.org/data/definitions/$it.html" }

    /** Advisory link for dependency findings, whose rule id is the OSV/GHSA/CVE id. */
    fun advisoryUrl(finding: Finding): String? =
        if (finding.kind == "dependency_vuln" && finding.ruleId.isNotBlank()) "https://osv.dev/vulnerability/${finding.ruleId}" else null

    fun summary(finding: Finding): String = buildString {
        when (finding.kind) {
            "dependency_vuln" -> {
                append("Vulnerable dependency ${finding.purl ?: ""}".trim()).append(". ")
                if (finding.fixedVersions.isNotEmpty()) {
                    append("Upgrade to ${finding.fixedVersions.joinToString(" or ")}.")
                } else {
                    append("No fixed version is published yet; consider a workaround, or accept the risk with an expiry date.")
                }
            }
            "licence" -> append("Dependency licence is not allowed by the licence policy. Replace the component, get an exception added to the policy, or accept the risk.")
            else -> {
                append(finding.title)
                if (finding.cwes.isNotEmpty()) {
                    append(" See ").append(finding.cwes.joinToString()).append(" for the weakness and its mitigations.")
                }
            }
        }
    }
}
