package io.github.mrichgml.mrsecscan.rider

import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.project.DumbAwareAction

/** Tools | mrSecScan | Refresh Findings from Server. */
class RefreshFromServerAction : DumbAwareAction() {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabled = e.project != null
    }
    override fun actionPerformed(e: AnActionEvent) {
        e.project?.let { FindingsService.getInstance(it).refreshFromServer() }
    }
}

/** Tools | mrSecScan | Scan Project Locally: runs the mrsecscan CLI on the project folder. */
class ScanProjectAction : DumbAwareAction() {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabled = e.project?.basePath != null
    }
    override fun actionPerformed(e: AnActionEvent) {
        e.project?.let { FindingsService.getInstance(it).scanLocally() }
    }
}
