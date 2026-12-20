package io.github.mrichgml.mrsecscan.rider

import com.intellij.execution.configurations.GeneralCommandLine
import com.intellij.execution.process.CapturingProcessHandler
import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.Task
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.util.messages.Topic
import io.github.mrichgml.mrsecscan.core.Finding
import io.github.mrichgml.mrsecscan.core.FindingMerger
import io.github.mrichgml.mrsecscan.core.SarifReader
import io.github.mrichgml.mrsecscan.core.ScanCommand
import io.github.mrichgml.mrsecscan.core.TriageRequest
import io.github.mrichgml.mrsecscan.core.TriageStates
import io.github.mrichgml.mrsecscan.core.WorkspaceRoot
import java.nio.file.Files
import java.nio.file.Path

fun interface FindingsListener {
    fun findingsChanged()

    companion object {
        @Topic.ProjectLevel
        val TOPIC: Topic<FindingsListener> = Topic.create("mrSecScan findings", FindingsListener::class.java)
    }
}

/** Holds the findings shown in the tool window and editors, and loads them from the server or a local scan. */
@Service(Service.Level.PROJECT)
class FindingsService(private val project: Project) {
    @Volatile
    var findings: List<Finding> = emptyList()
        private set

    /** Where the current findings came from, shown in the tool window. */
    @Volatile
    var source: String = "No results yet. Refresh from the server, or run a local scan."
        private set

    private val settings get() = MrSecScanSettings.getInstance(project)

    /** Repository root for finding paths and local scans. See [WorkspaceRoot]. */
    val basePath: Path? get() = project.basePath?.let { WorkspaceRoot.find(Path.of(it)) }

    fun findingsFor(file: VirtualFile): List<Finding> {
        val relative = relativePath(file) ?: return emptyList()
        return findings.filter { it.path == relative }
    }

    fun fileFor(finding: Finding): VirtualFile? =
        basePath?.resolve(finding.path)?.let { LocalFileSystem.getInstance().findFileByNioFile(it) }

    private fun relativePath(file: VirtualFile): String? {
        val base = basePath ?: return null
        val path = file.toNioPathOrNull()?.normalize() ?: return null
        return if (path.startsWith(base)) base.relativize(path).toString().replace('\\', '/') else null
    }

    fun refreshFromServer() {
        if (!settings.isServerConfigured) {
            notify("Set the server URL and project id in Settings | Tools | mrSecScan first.", NotificationType.WARNING)
            return
        }
        object : Task.Backgroundable(project, "Fetching mrSecScan findings", true) {
            override fun run(indicator: ProgressIndicator) {
                val result = settings.client().findings(settings.state.projectId)
                publish(result, "Open findings from the server (${result.size}), default branch.")
            }

            override fun onThrowable(error: Throwable) = notify("Could not fetch findings: ${error.message}", NotificationType.ERROR)
        }.queue()
    }

    fun scanLocally() {
        val base = basePath ?: return
        object : Task.Backgroundable(project, "Running mrSecScan", true) {
            override fun run(indicator: ProgressIndicator) {
                indicator.text = "Scanning ${base.fileName} with mrsecscan"
                val output = Files.createTempFile("mrsecscan-", ".sarif")
                try {
                    val engines = settings.state.engines.split(',').map(String::trim).filter(String::isNotEmpty)
                    val command = GeneralCommandLine(ScanCommand.build(settings.state.cliPath.ifBlank { "mrsecscan" }, base, output, engines))
                        .withWorkingDirectory(base)
                        .withParentEnvironmentType(GeneralCommandLine.ParentEnvironmentType.CONSOLE)
                    val result = CapturingProcessHandler(command).runProcessWithProgressIndicator(indicator)
                    if (result.isCancelled) return
                    if (!ScanCommand.succeeded(result.exitCode)) {
                        notify("mrsecscan failed (exit ${result.exitCode}): ${result.stderr.lines().takeLast(5).joinToString("\n")}", NotificationType.ERROR)
                        return
                    }
                    var local = SarifReader.read(Files.readString(output), base)
                    var note = "Local scan (${local.size} findings)."
                    if (settings.isServerConfigured) {
                        indicator.text = "Matching triage state from the server"
                        runCatching { settings.client().findings(settings.state.projectId, state = null, includeDuplicates = true) }
                            .onSuccess { local = FindingMerger.merge(local, it); note += " Triage state from the server." }
                            .onFailure { note += " Server not reachable, so triage state is not shown: ${it.message}" }
                    }
                    publish(local, note)
                } finally {
                    Files.deleteIfExists(output)
                }
            }

            override fun onThrowable(error: Throwable) =
                notify("Could not run mrsecscan: ${error.message}. Check the CLI path in Settings | Tools | mrSecScan.", NotificationType.ERROR)
        }.queue()
    }

    fun loadSarif(file: Path) {
        object : Task.Backgroundable(project, "Loading SARIF", false) {
            override fun run(indicator: ProgressIndicator) {
                val result = SarifReader.read(Files.readString(file), basePath)
                publish(result, "SARIF file ${file.fileName} (${result.size} findings).")
            }

            override fun onThrowable(error: Throwable) = notify("Could not read ${file.fileName}: ${error.message}", NotificationType.ERROR)
        }.queue()
    }

    fun triage(finding: Finding, request: TriageRequest) {
        val id = finding.id ?: return
        object : Task.Backgroundable(project, "Updating triage", false) {
            override fun run(indicator: ProgressIndicator) {
                val updated = settings.client().triage(id, TriageStates.forFinding(request, finding.kind))
                val merged = finding.copy(
                    state = updated.state,
                    stateReason = updated.stateReason,
                    acceptedRiskExpires = updated.acceptedRiskExpires,
                    vexJustification = updated.vexJustification,
                )
                publish(findings.map { if (it.fingerprint == finding.fingerprint) merged else it }, source)
                notify("Marked as ${io.github.mrichgml.mrsecscan.core.TriageStates.label(updated.state)}: ${finding.title}", NotificationType.INFORMATION)
            }

            override fun onThrowable(error: Throwable) = notify("Triage failed: ${error.message}", NotificationType.ERROR)
        }.queue()
    }

    private fun publish(result: List<Finding>, description: String) {
        findings = result
        source = description
        ApplicationManager.getApplication().invokeLater({
            project.messageBus.syncPublisher(FindingsListener.TOPIC).findingsChanged()
        }, project.disposed)
    }

    fun notify(message: String, type: NotificationType) {
        NotificationGroupManager.getInstance().getNotificationGroup("mrSecScan").createNotification(message, type).notify(project)
    }

    companion object {
        fun getInstance(project: Project): FindingsService = project.service()
    }
}

private fun VirtualFile.toNioPathOrNull(): Path? = runCatching { toNioPath() }.getOrNull()
