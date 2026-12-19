// Intentionally vulnerable test fixture. Do not copy.
using System;
using System.Diagnostics;
using System.IO;
using System.Xml;

namespace VulnerableApp
{
    public static class Data
    {
        public static XmlDocument LoadUntrusted(string xml)
        {
            var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() }; // CWE-611: XXE
            doc.LoadXml(xml);
            return doc;
        }

        public static void RunFromConsole()
        {
            var input = Console.ReadLine();
            Process.Start("cmd.exe", "/c " + input); // CWE-78: command injection
        }

        public static string ReadFromConsole()
        {
            var name = Console.ReadLine();
            return File.ReadAllText(Path.Combine("/data", name)); // CWE-22: path traversal
        }
    }
}
