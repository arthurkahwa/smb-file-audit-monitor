using Microsoft.Data.SqlClient;
using Testcontainers.MsSql;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>Erzeugt SQL-Server-Container für die Integrationstests (lokal über util02 und in der CI).</summary>
internal static class SqlTestContainer
{
    /// <summary>
    /// In der GitLab-CI (Job-Container auf util02) sind die gemappten Host-Ports durch die
    /// Host-Firewall gesperrt. Mit <c>SQL_CONTAINER_DIRECT_IP=true</c> verbindet sich der Test
    /// daher direkt über die Bridge-IP des SQL-Containers (Port 1433), siehe <c>.gitlab-ci.yml</c>.
    /// </summary>
    private static readonly bool DirectContainerIp =
        string.Equals(Environment.GetEnvironmentVariable("SQL_CONTAINER_DIRECT_IP"), "true", StringComparison.OrdinalIgnoreCase);

    /// <summary>Baut den Container; in der CI mit Label für das Aufräumen im after_script.</summary>
    public static MsSqlContainer Create()
    {
        var builder = new MsSqlBuilder("mcr.microsoft.com/mssql/server:2022-latest");
        // Label für das Aufräumen im after_script, falls der CI-Job abgebrochen wird
        var jobId = Environment.GetEnvironmentVariable("CI_JOB_ID");
        if (!string.IsNullOrEmpty(jobId))
            builder = builder.WithLabel("folderwatcher.ci-job", jobId);
        return builder.Build();
    }

    /// <summary>Verbindungszeichenfolge zu <c>master</c> des gestarteten Containers.</summary>
    public static SqlConnectionStringBuilder Master(MsSqlContainer container)
    {
        var master = new SqlConnectionStringBuilder(container.GetConnectionString()) { TrustServerCertificate = true };
        if (DirectContainerIp)
            master.DataSource = $"{container.IpAddress},{MsSqlBuilder.MsSqlPort}";
        return master;
    }
}
