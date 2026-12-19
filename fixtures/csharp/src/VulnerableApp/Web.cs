// Intentionally vulnerable test fixture. Do not copy.
using System.Data;
using System.Diagnostics;
using System.IO;
using System.Net;
using Microsoft.AspNetCore.Mvc;

namespace VulnerableApp
{
    [ApiController]
    [Route("files")]
    public class FilesController : ControllerBase
    {
        private readonly IDbConnection _connection;

        public FilesController(IDbConnection connection) => _connection = connection;

        [HttpGet("run")]
        public IActionResult Run(string arguments)
        {
            Process.Start("tool", arguments); // CWE-78: command injection
            return Ok();
        }

        [HttpGet("read")]
        public IActionResult Read(string name)
        {
            return Content(System.IO.File.ReadAllText(name)); // CWE-22: path traversal
        }

        [HttpGet("find")]
        public IActionResult Find(string user)
        {
            using var command = _connection.CreateCommand();
            command.CommandText = "SELECT * FROM users WHERE name = '" + user + "'"; // CWE-89: SQL injection
            return Ok(command.ExecuteScalar());
        }

        [HttpGet("go")]
        public IActionResult Go(string url)
        {
            return Redirect(url); // CWE-601: open redirect
        }
    }

    public static class Certificates
    {
        public static void DisableValidation()
        {
            ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => true; // CWE-295
        }
    }
}
