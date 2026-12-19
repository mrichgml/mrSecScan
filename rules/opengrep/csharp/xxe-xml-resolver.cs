using System.Xml;

class T
{
    void Bad()
    {
        // ruleid: mrsecscan.csharp.xxe-xml-resolver
        var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() };
        var settings = new XmlReaderSettings();
        // ruleid: mrsecscan.csharp.xxe-xml-resolver
        settings.DtdProcessing = DtdProcessing.Parse;
    }

    void Good()
    {
        // ok: mrsecscan.csharp.xxe-xml-resolver
        var doc = new XmlDocument { XmlResolver = null };
        // ok: mrsecscan.csharp.xxe-xml-resolver
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
    }
}
