package io.github.mrichgml.mrsecscan.core

import java.nio.file.Path

/** Builds the `mrsecscan scan` command line for a local scan. Kept here so it is unit tested. */
object ScanCommand {
    fun build(cli: String, sourceRoot: Path, output: Path, engines: List<String> = emptyList()): List<String> {
        val command = mutableListOf(cli, "scan", sourceRoot.toString(), "--output", output.toString(), "--no-teamcity")
        if (engines.isNotEmpty()) {
            command += listOf("--engines", engines.joinToString(","))
        }
        return command
    }

    /** Exit codes from `mrsecscan scan`: 0 clean, 1 findings at or above --fail-on. Anything else is a failure. */
    fun succeeded(exitCode: Int): Boolean = exitCode == 0 || exitCode == 1
}
