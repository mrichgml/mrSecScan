package io.github.mrichgml.mrsecscan.rider

import com.intellij.icons.AllIcons
import com.intellij.ide.BrowserUtil
import com.intellij.openapi.Disposable
import com.intellij.openapi.actionSystem.ActionManager
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.DefaultActionGroup
import com.intellij.openapi.actionSystem.ToggleAction
import com.intellij.openapi.fileChooser.FileChooser
import com.intellij.openapi.fileChooser.FileChooserDescriptorFactory
import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.options.ShowSettingsUtil
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.ComboBox
import com.intellij.openapi.ui.SimpleToolWindowPanel
import com.intellij.openapi.util.text.StringUtil
import com.intellij.ui.JBSplitter
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.table.TableView
import com.intellij.util.ui.ColumnInfo
import com.intellij.util.ui.JBUI
import com.intellij.util.ui.ListTableModel
import io.github.mrichgml.mrsecscan.core.Finding
import io.github.mrichgml.mrsecscan.core.FindingFilters
import io.github.mrichgml.mrsecscan.core.FixGuidance
import io.github.mrichgml.mrsecscan.core.Severity
import io.github.mrichgml.mrsecscan.core.TriageStates
import java.awt.BorderLayout
import java.awt.FlowLayout
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import javax.swing.JEditorPane
import javax.swing.JPanel
import javax.swing.ListSelectionModel
import javax.swing.event.HyperlinkEvent

/** The mrSecScan tool window: a findings table, a details pane with fix guidance, and actions. */
class FindingsPanel(private val project: Project, parent: Disposable) : SimpleToolWindowPanel(true, true) {
    private val service = FindingsService.getInstance(project)
    private val model = ListTableModel<Finding>(
        column("Severity", compareBy { it.severity.ordinal }) { it.severity.wireName },
        column("Title") { it.title },
        column("File") { "${it.path}:${it.line}" },
        column("Engine") { it.engine },
        column("State") { TriageStates.label(it.state) },
        column("YouTrack") { it.youTrackIssueId ?: "" },
    )
    private val table = TableView(model).apply {
        setSelectionMode(ListSelectionModel.SINGLE_SELECTION)
        setShowGrid(false)
    }
    private val sourceLabel = JBLabel().apply { border = JBUI.Borders.empty(4, 8) }
    private val details = JEditorPane("text/html", "").apply {
        isEditable = false
        border = JBUI.Borders.empty(8)
        addHyperlinkListener { if (it.eventType == HyperlinkEvent.EventType.ACTIVATED) BrowserUtil.browse(it.url) }
    }
    private var showTriaged = false
    private val severityBox = ComboBox(arrayOf(FindingFilters.ALL) + Severity.entries.map { it.wireName }.toTypedArray())
    private val engineBox = ComboBox(arrayOf(FindingFilters.ALL))
    private var updatingFilters = false

    val selected: Finding? get() = table.selectedObject

    init {
        val filters = JPanel(FlowLayout(FlowLayout.LEFT, 8, 2)).apply {
            add(JBLabel("Severity:"))
            add(severityBox)
            add(JBLabel("Engine:"))
            add(engineBox)
        }
        severityBox.addActionListener { if (!updatingFilters) reload() }
        engineBox.addActionListener { if (!updatingFilters) reload() }
        val splitter = JBSplitter(false, 0.65f).apply {
            firstComponent = JPanel(BorderLayout()).apply {
                add(JPanel(BorderLayout()).apply {
                    add(filters, BorderLayout.NORTH)
                    add(sourceLabel, BorderLayout.SOUTH)
                }, BorderLayout.NORTH)
                add(JBScrollPane(table), BorderLayout.CENTER)
            }
            secondComponent = JBScrollPane(details)
        }
        setContent(splitter)
        toolbar = ActionManager.getInstance().createActionToolbar("mrSecScan.Findings", actions(), true)
            .also { it.targetComponent = this }.component
        table.selectionModel.addListSelectionListener { if (!it.valueIsAdjusting) showDetails(selected) }
        table.addMouseListener(object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent) {
                if (e.clickCount == 2) selected?.let(::navigate)
            }
        })
        project.messageBus.connect(parent).subscribe(FindingsListener.TOPIC, FindingsListener { reload() })
        reload()
        PANELS[project] = this
        com.intellij.openapi.util.Disposer.register(parent) { PANELS.remove(project) }
    }

    private fun reload() {
        val previous = selected?.fingerprint
        val visible = service.findings.filter { showTriaged || it.isOpen }
        refreshEngineChoices(FindingFilters.engines(visible))
        model.items = FindingFilters.apply(
            service.findings,
            showTriaged,
            severityBox.selectedItem as? String,
            engineBox.selectedItem as? String,
        )
        sourceLabel.text = service.source
        previous?.let { fp -> select(fp) }
        if (selected == null) showDetails(null)
    }

    private fun refreshEngineChoices(engines: List<String>) {
        val selected = engineBox.selectedItem as? String ?: FindingFilters.ALL
        updatingFilters = true
        try {
            engineBox.removeAllItems()
            engineBox.addItem(FindingFilters.ALL)
            engines.forEach(engineBox::addItem)
            engineBox.selectedItem = if (selected == FindingFilters.ALL || selected in engines) selected else FindingFilters.ALL
        } finally {
            updatingFilters = false
        }
    }

    private fun select(fingerprint: String) {
        val row = model.items.indexOfFirst { it.fingerprint == fingerprint }
        if (row >= 0) {
            val viewRow = table.convertRowIndexToView(row)
            table.selectionModel.setSelectionInterval(viewRow, viewRow)
            table.scrollRectToVisible(table.getCellRect(viewRow, 0, true))
        }
    }

    private fun navigate(finding: Finding) {
        val file = service.fileFor(finding)
        if (file == null) {
            service.notify("${finding.path} is not in this project.", com.intellij.notification.NotificationType.WARNING)
            return
        }
        OpenFileDescriptor(project, file, finding.line - 1, maxOf((finding.column ?: 1) - 1, 0)).navigate(true)
    }

    private fun showDetails(finding: Finding?) {
        if (finding == null) {
            details.text = "<html><body>Select a finding to see details and how to fix it.</body></html>"
            return
        }
        fun esc(s: String) = StringUtil.escapeXmlEntities(s)
        val links = buildList {
            finding.cwes.forEach { cwe -> FixGuidance.cweUrl(cwe)?.let { add("<a href=\"$it\">${esc(cwe)}</a>") } }
            FixGuidance.advisoryUrl(finding)?.let { add("<a href=\"$it\">Advisory on OSV</a>") }
        }
        details.text = buildString {
            append("<html><body>")
            append("<h3>${esc(finding.title)}</h3>")
            append("<p><b>${finding.severity.wireName}</b> · ${esc(finding.engine)} <code>${esc(finding.ruleId)}</code></p>")
            append("<p>${esc(finding.path)}:${finding.line}</p>")
            append("<p><b>State:</b> ${TriageStates.label(finding.state)}")
            finding.stateReason?.let { append(" (${esc(it)})") }
            finding.acceptedRiskExpires?.let { append(", until $it") }
            finding.vexJustification?.let { append("<br><b>VEX justification:</b> ${esc(it)}") }
            finding.youTrackIssueId?.let { append("<br><b>YouTrack:</b> ${esc(it)}") }
            finding.introducedCommit?.let { append("<br><b>Introduced:</b> ${esc(it)}") }
            finding.fixedCommit?.let { append("<br><b>Fixed in:</b> ${esc(it)}") }
            append("</p><h4>How to fix</h4><p>${esc(FixGuidance.summary(finding))}</p>")
            if (links.isNotEmpty()) append("<p>${links.joinToString(" · ")}</p>")
            if (finding.id == null) append("<p><i>Local result: upload a scan to the server to triage it.</i></p>")
            append("</body></html>")
        }
        details.caretPosition = 0
    }

    private fun actions() = DefaultActionGroup().apply {
        add(ActionManager.getInstance().getAction("mrSecScan.Refresh"))
        add(ActionManager.getInstance().getAction("mrSecScan.Scan"))
        add(object : DumbAwareAction("Load SARIF File…", "Show results from a SARIF file", AllIcons.Actions.MenuOpen) {
            override fun actionPerformed(e: AnActionEvent) {
                val descriptor = FileChooserDescriptorFactory.createSingleFileDescriptor("sarif")
                FileChooser.chooseFile(descriptor, project, null)?.let { service.loadSarif(it.toNioPath()) }
            }
        })
        addSeparator()
        add(object : DumbAwareAction("Triage…", "Change this finding's triage state on the server", AllIcons.Actions.Edit) {
            override fun getActionUpdateThread() = ActionUpdateThread.EDT
            override fun update(e: AnActionEvent) {
                e.presentation.isEnabled = selected?.id != null && selected?.state != TriageStates.FIXED
            }
            override fun actionPerformed(e: AnActionEvent) {
                val finding = selected ?: return
                val dialog = TriageDialog(project, finding)
                if (dialog.showAndGet()) service.triage(finding, dialog.request())
            }
        })
        add(object : DumbAwareAction("Go to Source", null, AllIcons.Actions.EditSource) {
            override fun getActionUpdateThread() = ActionUpdateThread.EDT
            override fun update(e: AnActionEvent) {
                e.presentation.isEnabled = selected != null
            }
            override fun actionPerformed(e: AnActionEvent) {
                selected?.let(::navigate)
            }
        })
        add(object : ToggleAction("Show Triaged and Fixed", "Also show findings that are not open", AllIcons.Actions.Show) {
            override fun getActionUpdateThread() = ActionUpdateThread.EDT
            override fun isSelected(e: AnActionEvent) = showTriaged
            override fun setSelected(e: AnActionEvent, state: Boolean) {
                showTriaged = state
                reload()
            }
        })
        addSeparator()
        add(object : DumbAwareAction("Settings", null, AllIcons.General.Settings) {
            override fun actionPerformed(e: AnActionEvent) {
                ShowSettingsUtil.getInstance().showSettingsDialog(project, MrSecScanConfigurable::class.java)
            }
        })
    }

    companion object {
        private val PANELS = java.util.concurrent.ConcurrentHashMap<Project, FindingsPanel>()

        fun selectInToolWindow(project: Project, finding: Finding) {
            PANELS[project]?.select(finding.fingerprint)
        }

        private fun column(name: String, comparator: Comparator<Finding>? = null, value: (Finding) -> String) =
            object : ColumnInfo<Finding, String>(name) {
                override fun valueOf(item: Finding): String = value(item)
                override fun getComparator(): Comparator<Finding> = comparator ?: compareBy(value)
            }

    }
}
