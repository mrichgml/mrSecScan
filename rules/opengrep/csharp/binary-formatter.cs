using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Runtime.Serialization.Formatters.Soap;
using System.Runtime.Serialization;
using System.Text.Json;

class T
{
    object Bad(Stream stream)
    {
        // ruleid: mrsecscan.csharp.binary-formatter
        var a = new BinaryFormatter().Deserialize(stream);
        var formatter = new BinaryFormatter();
        // ruleid: mrsecscan.csharp.binary-formatter
        var b = formatter.Deserialize(stream);
        // ruleid: mrsecscan.csharp.binary-formatter
        var c = new SoapFormatter().Deserialize(stream);
        return a ?? b ?? c;
    }

    object Good(string json)
    {
        // ok: mrsecscan.csharp.binary-formatter
        return JsonSerializer.Deserialize<Payload>(json);
    }

    class Payload { }
}
