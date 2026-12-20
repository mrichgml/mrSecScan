package io.github.mrichgml.mrsecscan.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class WorkspaceRootTest {
    @TempDir
    lateinit var root: Path

    private fun nested(): Path = Files.createDirectories(root.resolve("src/App"))

    @Test
    fun `nearest mrsecscan folder wins`() {
        Files.createDirectory(root.resolve(".mrsecscan"))
        Files.createDirectory(root.resolve(".git"))
        Files.writeString(root.resolve(".p4config"), "P4CLIENT=demo")
        val nearer = Files.createDirectory(root.resolve("src"))
        Files.createDirectory(nearer.resolve(".mrsecscan"))

        assertEquals(nearer.toAbsolutePath().normalize(), WorkspaceRoot.find(nested(), ".p4config"))
    }

    @Test
    fun `P4CONFIG file wins over git`() {
        Files.createDirectory(root.resolve(".git"))
        val client = Files.createDirectory(root.resolve("src"))
        Files.writeString(client.resolve(".p4config"), "P4CLIENT=demo")

        assertEquals(client.toAbsolutePath().normalize(), WorkspaceRoot.find(nested(), ".p4config"))
    }

    @Test
    fun `git folder or file is used when no earlier marker exists`() {
        Files.createDirectory(root.resolve(".git"))
        assertEquals(root.toAbsolutePath().normalize(), WorkspaceRoot.find(nested(), ""))

        Files.delete(root.resolve(".git"))
        Files.writeString(root.resolve(".git"), "gitdir: ../.git/worktrees/app")
        assertEquals(root.toAbsolutePath().normalize(), WorkspaceRoot.find(nested(), ""))
    }

    @Test
    fun `project folder is the fallback`() {
        val start = nested()
        assertEquals(start.toAbsolutePath().normalize(), WorkspaceRoot.find(start, ""))
    }

    @Test
    fun `path-like P4CONFIG values are ignored`() {
        Files.createDirectory(root.resolve(".git"))
        Files.writeString(root.resolve(".p4config"), "P4CLIENT=demo")

        assertNull(WorkspaceRoot.fileName("../.p4config"))
        assertNull(WorkspaceRoot.fileName("dir/.p4config"))
        assertNull(WorkspaceRoot.fileName("dir\\.p4config"))
        assertEquals(root.toAbsolutePath().normalize(), WorkspaceRoot.find(nested(), "../.p4config"))
    }
}
