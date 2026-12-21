namespace MrSecScan.Tests;

public class ScannerImageTests
{
    [Fact]
    public void Scanner_dockerfile_keeps_the_all_in_one_image_and_adds_slim_targets()
    {
        var dockerfile = File.ReadAllText(Path.Combine(Repo.Root, "deploy/docker/scanner.Dockerfile"));
        foreach (var target in new[] { "scanner-base", "scanner-cpp", "scanner-dotnet", "scanner-java", "scanner-rust", "scanner" })
        {
            Assert.Contains($"AS {target}", dockerfile, StringComparison.Ordinal);
        }

        Assert.Contains("mcr.microsoft.com/dotnet/runtime:", dockerfile, StringComparison.Ordinal);
        Assert.Contains("clang-tidy cppcheck", dockerfile, StringComparison.Ordinal);
        Assert.Contains("openjdk-21-jdk-headless", dockerfile, StringComparison.Ordinal);
        Assert.Contains("dotnet-fsharplint", dockerfile, StringComparison.Ordinal);
        Assert.Contains("clippy", dockerfile, StringComparison.Ordinal);
    }

    [Fact]
    public void Compose_lets_each_scanner_service_choose_an_image()
    {
        var compose = File.ReadAllText(Path.Combine(Repo.Root, "deploy/compose/docker-compose.yml"));
        Assert.Contains("MRSECSCAN_SCANNER_IMAGE", compose, StringComparison.Ordinal);
        Assert.Contains("MRSECSCAN_SCANNER_BASE_IMAGE", compose, StringComparison.Ordinal);
        Assert.Contains("MRSECSCAN_SCANNER_CPP_IMAGE", compose, StringComparison.Ordinal);
        Assert.Contains("MRSECSCAN_SCANNER_DOTNET_IMAGE", compose, StringComparison.Ordinal);
        Assert.Contains("MRSECSCAN_SCANNER_JAVA_IMAGE", compose, StringComparison.Ordinal);
        Assert.Contains("MRSECSCAN_SCANNER_RUST_IMAGE", compose, StringComparison.Ordinal);
        Assert.Contains("target: scanner-cpp", compose, StringComparison.Ordinal);
        Assert.Contains("profiles: [tools, cpp]", compose, StringComparison.Ordinal);
    }

    [Fact]
    public void Helm_chart_records_the_chosen_scanner_image()
    {
        var values = File.ReadAllText(Path.Combine(Repo.Root, "deploy/helm/mrsecscan/values.yaml"));
        var schema = File.ReadAllText(Path.Combine(Repo.Root, "deploy/helm/mrsecscan/values.schema.json"));
        var helpers = File.ReadAllText(Path.Combine(Repo.Root, "deploy/helm/mrsecscan/templates/_helpers.tpl"));
        var config = File.ReadAllText(Path.Combine(Repo.Root, "deploy/helm/mrsecscan/templates/scanner-configmap.yaml"));
        Assert.Contains("image: all", values, StringComparison.Ordinal);
        Assert.Contains("mrsecscan-scanner-rust", values, StringComparison.Ordinal);
        Assert.Contains("\"cpp\"", schema, StringComparison.Ordinal);
        Assert.Contains("mrsecscan.scannerImage", helpers, StringComparison.Ordinal);
        Assert.Contains("mrsecscan.scannerImage", config, StringComparison.Ordinal);
    }

    [Fact]
    public void TeamCity_meta_runner_can_choose_a_scanner_image()
    {
        var xml = File.ReadAllText(Path.Combine(Repo.Root, "deploy/teamcity/mrSecScan_Scan.xml"));
        var dsl = File.ReadAllText(Path.Combine(Repo.Root, "deploy/teamcity/settings.kts.example"));
        Assert.Contains("mrsecscan.flavour", xml, StringComparison.Ordinal);
        Assert.Contains("mrsecscan-scanner-cpp", xml, StringComparison.Ordinal);
        Assert.Contains("data_3='cpp'", xml, StringComparison.Ordinal);
        Assert.Contains("plugin.docker.imageId", xml, StringComparison.Ordinal);
        Assert.Contains("%mrsecscan.image%", xml, StringComparison.Ordinal);
        Assert.Contains("mrsecscan-scanner-cpp", dsl, StringComparison.Ordinal);
    }
}
