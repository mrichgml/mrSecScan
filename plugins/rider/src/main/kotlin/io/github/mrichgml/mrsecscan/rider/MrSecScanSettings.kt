package io.github.mrichgml.mrsecscan.rider

import com.intellij.credentialStore.CredentialAttributes
import com.intellij.credentialStore.Credentials
import com.intellij.credentialStore.generateServiceName
import com.intellij.ide.passwordSafe.PasswordSafe
import com.intellij.openapi.components.PersistentStateComponent
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.State
import com.intellij.openapi.components.Storage
import com.intellij.openapi.components.service
import com.intellij.openapi.project.Project
import io.github.mrichgml.mrsecscan.core.ServerClient

/**
 * Per-project settings, stored in `.idea/mrsecscan.xml` so a team can share them. The API key is never stored
 * there: it goes in the IDE's password safe (OS keychain), keyed by server URL.
 */
@Service(Service.Level.PROJECT)
@State(name = "MrSecScanSettings", storages = [Storage("mrsecscan.xml")])
class MrSecScanSettings : PersistentStateComponent<MrSecScanSettings.State> {
    class State {
        var serverUrl: String = ""
        var projectId: String = ""
        var allowHttp: Boolean = false
        var cliPath: String = "mrsecscan"
        var engines: String = ""
    }

    private var state = State()

    override fun getState(): State = state

    override fun loadState(state: State) {
        this.state = state
    }

    val isServerConfigured: Boolean get() = state.serverUrl.isNotBlank() && state.projectId.isNotBlank()

    var apiKey: String
        get() = PasswordSafe.instance.getPassword(credentialAttributes(state.serverUrl)).orEmpty()
        set(value) {
            PasswordSafe.instance.set(credentialAttributes(state.serverUrl), if (value.isBlank()) null else Credentials("api-key", value))
        }

    /** Call from a background thread: reading the password safe can block. */
    fun client(): ServerClient = ServerClient(state.serverUrl, apiKey, state.allowHttp)

    companion object {
        fun getInstance(project: Project): MrSecScanSettings = project.service()

        private fun credentialAttributes(serverUrl: String) =
            CredentialAttributes(generateServiceName("mrSecScan", serverUrl.trim().trimEnd('/')))
    }
}
