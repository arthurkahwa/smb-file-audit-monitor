using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Text;
using SmbFileAuditMonitor.Shared.Auditing;

namespace SmbFileAuditMonitor.WatcherService.Adapters;

/// <summary>
/// Startet <c>auditpol.exe</c> aus dem Systemverzeichnis (kein PATH-Suchlauf, keine Shell) mit den festen Argumenten
/// aus <see cref="AuditpolArguments"/>. Ausgabe und Laufzeit sind begrenzt; bei Überschreitung wird der Prozess
/// beendet. Die Auswertung liegt plattformneutral in <see cref="AuditpolPolicyReader"/>.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AuditpolProcessRunner : IAuditpolRunner
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    /// <inheritdoc />
    public async Task<AuditpolRunResult> RunAsync(AuditSubcategory subcategory, CancellationToken ct)
    {
        var system = Environment.SystemDirectory;
        var info = new ProcessStartInfo(Path.Combine(system, "auditpol.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = false,
            WorkingDirectory = system,
            StandardOutputEncoding = OemEncoding(),
        };
        foreach (var argument in AuditpolArguments.For(subcategory))
            info.ArgumentList.Add(argument);

        using var process = Process.Start(info) ?? throw new InvalidOperationException("auditpol konnte nicht gestartet werden.");
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(Timeout);

        try
        {
            var stderr = DiscardAsync(process.StandardError, limit.Token);
            var (output, truncated) = await ReadBoundedAsync(process.StandardOutput, AuditPolicyParser.MaxOutputLength, limit.Token).ConfigureAwait(false);
            if (truncated)
                Kill(process);
            await process.WaitForExitAsync(limit.Token).ConfigureAwait(false);
            await stderr.ConfigureAwait(false);
            return new AuditpolRunResult(truncated ? -1 : process.ExitCode, output, truncated);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            Kill(process);
            throw new TimeoutException("auditpol überschritt die zulässige Laufzeit.");
        }
        catch
        {
            Kill(process);
            throw;
        }
    }

    // auditpol schreibt in der OEM-Codepage der Konsole; ohne Registrierung kennt .NET sie nicht
    private static Encoding OemEncoding()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        return Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage);
    }

    private static async Task<(string Output, bool Truncated)> ReadBoundedAsync(TextReader reader, int maxChars, CancellationToken ct)
    {
        var builder = new StringBuilder();
        var buffer = new char[4096];
        while (true)
        {
            var read = await reader.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false);
            if (read == 0)
                return (builder.ToString(), false);
            if (builder.Length + read > maxChars)
                return (builder.ToString(), true);
            builder.Append(buffer, 0, read);
        }
    }

    // Standardfehlerausgabe wird gelesen und verworfen, damit der Prozess nie an einem vollen Puffer hängt
    private static async Task DiscardAsync(TextReader reader, CancellationToken ct)
    {
        var buffer = new char[1024];
        while (await reader.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false) > 0)
        {
        }
    }

    private static void Kill(Process process)
    {
        try
        {
            if (!process.HasExited)
                process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
            // Prozess ist bereits beendet
        }
    }
}
