package io.github.mrichgml.mrsecscan.rider

import com.intellij.icons.AllIcons
import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.editor.Editor
import com.intellij.openapi.editor.EditorFactory
import com.intellij.openapi.editor.markup.GutterIconRenderer
import com.intellij.openapi.editor.markup.HighlighterLayer
import com.intellij.openapi.editor.markup.RangeHighlighter
import com.intellij.openapi.editor.markup.TextAttributes
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.fileEditor.FileEditorManagerListener
import com.intellij.openapi.project.Project
import com.intellij.openapi.util.Key
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.openapi.wm.ToolWindowManager
import com.intellij.ui.JBColor
import com.intellij.openapi.util.text.StringUtil
import io.github.mrichgml.mrsecscan.core.Finding
import io.github.mrichgml.mrsecscan.core.Severity
import io.github.mrichgml.mrsecscan.core.TriageStates
import java.awt.Color
import javax.swing.Icon

/**
 * Marks findings in open editors with a gutter icon and an error-stripe mark. It uses the editor markup model
 * rather than an annotator, so it works for every file type in Rider, including C# and C++ files that the
 * ReSharper back end highlights.
 */
object FindingHighlighter {
    private val HIGHLIGHTERS = Key.create<List<RangeHighlighter>>("mrSecScan.highlighters")

    fun refreshAll(project: Project) {
        for (editor in EditorFactory.getInstance().allEditors) {
            if (editor.project == project) refresh(project, editor)
        }
    }

    fun refresh(project: Project, editor: Editor) {
        val file = FileDocumentManager.getInstance().getFile(editor.document) ?: return
        editor.getUserData(HIGHLIGHTERS)?.forEach { editor.markupModel.removeHighlighter(it) }
        val findings = FindingsService.getInstance(project).findingsFor(file).filter { it.isOpen }
        val lineCount = editor.document.lineCount
        val added = findings.groupBy { it.line }.mapNotNull { (line, onLine) ->
            val index = (line - 1).coerceIn(0, maxOf(lineCount - 1, 0))
            if (lineCount == 0) return@mapNotNull null
            val worst = onLine.minBy { it.severity.ordinal }
            val attributes = TextAttributes().apply { errorStripeColor = stripeColor(worst.severity) }
            editor.markupModel.addLineHighlighter(index, HighlighterLayer.WARNING, attributes).apply {
                gutterIconRenderer = FindingGutterIcon(project, onLine)
                errorStripeTooltip = tooltip(onLine)
                isThinErrorStripeMark = false
            }
        }
        editor.putUserData(HIGHLIGHTERS, added)
    }

    fun icon(severity: Severity): Icon = when (severity) {
        Severity.CRITICAL, Severity.HIGH -> AllIcons.General.Error
        Severity.MEDIUM -> AllIcons.General.Warning
        else -> AllIcons.General.Information
    }

    private fun stripeColor(severity: Severity): Color = when (severity) {
        Severity.CRITICAL, Severity.HIGH -> JBColor.RED
        Severity.MEDIUM -> JBColor.ORANGE
        else -> JBColor.GRAY
    }

    fun tooltip(findings: List<Finding>): String = findings.joinToString("<hr>", "<html>", "</html>") {
        "<b>mrSecScan ${it.severity.wireName}</b>: ${StringUtil.escapeXmlEntities(it.title)}<br>" +
            "${it.engine} ${StringUtil.escapeXmlEntities(it.ruleId)}" +
            (if (it.cwes.isNotEmpty()) " · ${it.cwes.joinToString()}" else "") +
            " · ${TriageStates.label(it.state)}" + (it.youTrackIssueId?.let { id -> " · $id" } ?: "")
    }

    private class FindingGutterIcon(private val project: Project, private val findings: List<Finding>) : GutterIconRenderer() {
        override fun getIcon(): Icon = icon(findings.minOf { it.severity })
        override fun getTooltipText(): String = tooltip(findings)
        override fun isNavigateAction(): Boolean = true
        override fun getClickAction(): AnAction = object : AnAction() {
            override fun actionPerformed(e: AnActionEvent) {
                ToolWindowManager.getInstance(project).getToolWindow(FindingsToolWindowFactory.ID)?.show {
                    FindingsPanel.selectInToolWindow(project, findings.first())
                }
            }
        }
        override fun equals(other: Any?): Boolean = other is FindingGutterIcon && other.findings == findings
        override fun hashCode(): Int = findings.hashCode()
    }
}

/** Highlights a file when it is opened. Registered in plugin.xml. */
class FindingEditorListener(private val project: Project) : FileEditorManagerListener {
    override fun fileOpened(source: FileEditorManager, file: VirtualFile) {
        source.getAllEditors(file).forEach { fileEditor ->
            (fileEditor as? com.intellij.openapi.fileEditor.TextEditor)?.editor?.let { FindingHighlighter.refresh(project, it) }
        }
    }
}

/** Re-highlights open editors when findings change. Registered in plugin.xml. */
class FindingsHighlightListener(private val project: Project) : FindingsListener {
    override fun findingsChanged() = FindingHighlighter.refreshAll(project)
}
