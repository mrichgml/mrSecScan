package io.github.mrichgml.mrsecscan.rider

import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.ComboBox
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.openapi.ui.ValidationInfo
import com.intellij.ui.dsl.listCellRenderer.textListCellRenderer
import com.intellij.ui.components.JBTextArea
import com.intellij.ui.components.JBTextField
import com.intellij.ui.dsl.builder.AlignX
import com.intellij.ui.dsl.builder.panel
import io.github.mrichgml.mrsecscan.core.Finding
import io.github.mrichgml.mrsecscan.core.TriageRequest
import io.github.mrichgml.mrsecscan.core.TriageStates
import io.github.mrichgml.mrsecscan.core.VexJustifications
import java.time.LocalDate
import java.time.format.DateTimeParseException
import javax.swing.JComponent

/** Asks for the new triage state, the reason and, for accepted risk, an expiry date. Rules match the server. */
class TriageDialog(project: Project, private val finding: Finding) : DialogWrapper(project) {
    private val expiresField = JBTextField(finding.acceptedRiskExpires ?: LocalDate.now().plusDays(90).toString(), 12)
    private val stateBox: ComboBox<String> = ComboBox(TriageStates.MANUAL.toTypedArray())
    private val reasonArea = JBTextArea(finding.stateReason.orEmpty(), 4, 40).apply { lineWrap = true; wrapStyleWord = true }
    private val justificationBox: ComboBox<String> = ComboBox((listOf(NONE) + VexJustifications.ALL).toTypedArray())

    init {
        stateBox.renderer = textListCellRenderer { it?.let(TriageStates::label) }
        stateBox.selectedItem = if (finding.state in TriageStates.MANUAL) finding.state else TriageStates.CONFIRMED
        justificationBox.selectedItem = finding.vexJustification?.takeIf { it in VexJustifications.ALL } ?: NONE
        refreshEnabled()
        stateBox.addActionListener { refreshEnabled() }
        title = "Triage Finding"
        init()
    }

    override fun createCenterPanel(): JComponent = panel {
        row { label("<html><b>${com.intellij.openapi.util.text.StringUtil.escapeXmlEntities(finding.title)}</b><br>${finding.path}:${finding.line}</html>") }
        row("State:") { cell(stateBox) }
        row("Reason:") { scrollCell(reasonArea).align(AlignX.FILL) }
            .rowComment("Needed for false positive, won't fix and accepted risk. Recorded in the audit trail.")
        row("Accepted risk expires:") { cell(expiresField) }.rowComment("yyyy-mm-dd, in the future.")
        if (finding.isDependency) {
            row("VEX justification:") { cell(justificationBox) }
                .rowComment("Optional. Why this dependency vulnerability does not affect the product. Only with false positive, won't fix or accepted risk.")
        }
    }

    override fun getPreferredFocusedComponent(): JComponent = reasonArea

    private fun expires(): LocalDate? =
        if (stateBox.selectedItem != TriageStates.ACCEPTED_RISK) null
        else try { LocalDate.parse(expiresField.text.trim()) } catch (_: DateTimeParseException) { null }

    private fun justification(): String? {
        if (!finding.isDependency || stateBox.selectedItem !in TriageStates.JUSTIFICATION_STATES) return null
        val selected = justificationBox.selectedItem as? String
        return selected?.takeIf { it != NONE }
    }

    private fun refreshEnabled() {
        expiresField.isEnabled = stateBox.selectedItem == TriageStates.ACCEPTED_RISK
        justificationBox.isEnabled = finding.isDependency && stateBox.selectedItem in TriageStates.JUSTIFICATION_STATES
    }

    fun request(): TriageRequest = TriageStates.forFinding(
        TriageRequest(stateBox.selectedItem as String, reasonArea.text.trim().ifEmpty { null }, expires(), justification()),
        finding.kind,
    )

    override fun doValidate(): ValidationInfo? {
        if (stateBox.selectedItem == TriageStates.ACCEPTED_RISK && expires() == null && expiresField.text.isNotBlank()) {
            return ValidationInfo("Use the format yyyy-mm-dd.", expiresField)
        }
        val errors = TriageStates.validate(request(), LocalDate.now(), finding.kind)
        return errors.firstOrNull()?.let {
            val component = when {
                "reason" in it -> reasonArea
                "justification" in it.lowercase() || "VEX" in it -> justificationBox
                else -> expiresField
            }
            ValidationInfo(it, component)
        }
    }

    companion object {
        private const val NONE = "None"
    }
}
