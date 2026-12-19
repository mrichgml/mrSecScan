package io.github.mrichgml.mrsecscan.rider

import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.options.BoundConfigurable
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.DialogPanel
import com.intellij.openapi.ui.Messages
import com.intellij.ui.components.JBCheckBox
import com.intellij.ui.components.JBPasswordField
import com.intellij.ui.components.JBTextField
import com.intellij.ui.dsl.builder.AlignX
import com.intellij.ui.dsl.builder.bindSelected
import com.intellij.ui.dsl.builder.bindText
import com.intellij.ui.dsl.builder.panel
import io.github.mrichgml.mrsecscan.core.ServerClient

/** Settings | Tools | mrSecScan. */
class MrSecScanConfigurable(private val project: Project) : BoundConfigurable("mrSecScan") {
    private val settings = MrSecScanSettings.getInstance(project)
    private val apiKeyField = JBPasswordField()
    private var loadedKey = ""
    private lateinit var urlField: JBTextField
    private lateinit var allowHttpBox: JBCheckBox

    override fun createPanel(): DialogPanel {
        val state = settings.state
        return panel {
            group("Server") {
                row("Server URL:") {
                    urlField = textField().bindText(state::serverUrl).align(AlignX.FILL)
                        .comment("For example https://mrsecscan.example.com. Leave empty to use local scans only.").component
                }
                row("Project id:") {
                    textField().bindText(state::projectId).align(AlignX.FILL)
                        .comment("The project's id from GET /api/projects.")
                }
                row("API key:") {
                    cell(apiKeyField).align(AlignX.FILL).comment("Stored in the IDE password safe, not in the project.")
                }
                row {
                    allowHttpBox = checkBox("Allow plain http (private networks only)").bindSelected(state::allowHttp).component
                }
                row {
                    button("Test Connection") { testConnection() }
                }
            }
            group("Local scan") {
                row("mrsecscan CLI:") {
                    textField().bindText(state::cliPath).align(AlignX.FILL)
                        .comment("Path to the mrsecscan executable, or just mrsecscan if it is on PATH.")
                }
                row("Engines:") {
                    textField().bindText(state::engines).align(AlignX.FILL)
                        .comment("Comma-separated, for example cppcheck,opengrep. Empty runs every installed engine.")
                }
            }
        }.also {
            ApplicationManager.getApplication().executeOnPooledThread {
                val key = settings.apiKey
                ApplicationManager.getApplication().invokeLater { loadedKey = key; apiKeyField.text = key }
            }
        }
    }

    override fun isModified(): Boolean = super.isModified() || String(apiKeyField.password) != loadedKey

    override fun apply() {
        super.apply()
        val key = String(apiKeyField.password)
        if (key != loadedKey) {
            ApplicationManager.getApplication().executeOnPooledThread { settings.apiKey = key }
            loadedKey = key
        }
    }

    private fun testConnection() {
        val url = urlField.text
        val key = String(apiKeyField.password)
        val allowHttp = allowHttpBox.isSelected
        val result = ProgressManager.getInstance().runProcessWithProgressSynchronously<String, Exception>({
            runCatching {
                val projects = ServerClient(url, key, allowHttp).projects()
                "Connected. The server has ${projects.size} project(s): " + projects.joinToString { "${it.name} (${it.id})" }
            }.getOrElse { "Connection failed: ${it.message}" }
        }, "Testing mrSecScan Connection", true, project)
        Messages.showInfoMessage(project, result, "mrSecScan")
    }
}
