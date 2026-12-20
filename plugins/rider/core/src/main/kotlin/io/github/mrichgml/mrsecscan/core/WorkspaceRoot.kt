package io.github.mrichgml.mrsecscan.core

import java.nio.file.Files
import java.nio.file.Path

/**
 * Finds the repository root used for finding paths and local scans.
 * From [start] upwards, the first match is: a folder that contains `.mrsecscan`, then a folder that
 * contains the file named by `P4CONFIG`, then a folder that contains `.git`, then [start] itself.
 */
object WorkspaceRoot {
    const val P4CONFIG = "P4CONFIG"

    /**
     * Resolves the repository root. [p4ConfigFileName] is the `P4CONFIG` value; null reads the process
     * environment. A value that is not a bare file name is ignored.
     */
    @JvmStatic
    @JvmOverloads
    fun find(start: Path, p4ConfigFileName: String? = System.getenv(P4CONFIG)): Path {
        val origin = start.toAbsolutePath().normalize()
        val p4Name = fileName(p4ConfigFileName)
        return first(origin) { Files.isDirectory(it.resolve(".mrsecscan")) }
            ?: p4Name?.let { name -> first(origin) { Files.isRegularFile(it.resolve(name)) } }
            ?: first(origin) { Files.exists(it.resolve(".git")) }
            ?: origin
    }

    /** A P4CONFIG value must be a file name. Paths are rejected so the search stays inside each folder. */
    internal fun fileName(value: String?): String? {
        val name = value?.trim().orEmpty()
        if (name.isEmpty() || name == "." || name == ".." || name.contains('/') || name.contains('\\')) {
            return null
        }
        return name
    }

    private fun first(start: Path, match: (Path) -> Boolean): Path? {
        var dir: Path? = start
        while (dir != null) {
            if (match(dir)) return dir
            dir = dir.parent
        }
        return null
    }
}
