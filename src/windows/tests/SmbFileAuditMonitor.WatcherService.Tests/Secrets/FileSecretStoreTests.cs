using System.Security.Cryptography;
using System.Text;
using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WatcherService.Tests.Secrets;

/// <summary>
/// Dateibasierter Secret-Store; unter Windows schützt DPAPI die Blobs, hier ein Fake-Protector,
/// der die Bindung an die Entropie (= Secret-Name) prüft.
/// </summary>
public sealed class FileSecretStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sfam-secrets-" + Guid.NewGuid().ToString("N"));
    private readonly FileSecretStore _store;

    public FileSecretStoreTests() => _store = new FileSecretStore(_dir, new FakeProtector());

    public void Dispose()
    {
        if (Directory.Exists(_dir))
            Directory.Delete(_dir, recursive: true);
    }

    [Fact]
    public void Wächter_prüft_das_Verzeichnis_vor_jedem_Zugriff()
    {
        var guard = new RecordingGuard();
        var store = new FileSecretStore(_dir, new FakeProtector(), guard);

        store.Set("a", [1]);
        _ = store.Get("a");
        _ = store.Remove("a");

        // Set prüft vor dem Schreiben und erneut unmittelbar vor dem Austausch der Datei
        Assert.Equal([_dir, _dir, _dir, _dir], guard.Calls);
    }

    [Fact]
    public void Verweigert_der_Wächter_wird_nichts_geschrieben()
    {
        var store = new FileSecretStore(_dir, new FakeProtector(), new RejectingGuard());

        Assert.Throws<InvalidOperationException>(() => store.Set("a", [1]));
        Assert.Throws<InvalidOperationException>(() => store.Get("a"));
        Assert.False(Directory.Exists(_dir));
    }

    // --- Bereichsbindung (Header im geschützten Payload) ---

    [Fact]
    public void Blob_eines_anderen_Bereichs_wird_abgelehnt()
    {
        new FileSecretStore(_dir, new FakeProtector(), scope: SecretScope.LocalMachine).Set("a", [1, 2, 3]);
        var currentUser = new FileSecretStore(_dir, new FakeProtector(), scope: SecretScope.CurrentUser);

        var ex = Assert.Throws<CryptographicException>(() => currentUser.Get("a"));
        Assert.Contains("Bereich", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Standardbereich_ist_CurrentUser()
    {
        new FileSecretStore(_dir, new FakeProtector(), scope: SecretScope.CurrentUser).Set("a", [1]);

        Assert.Equal([1], _store.Get("a"));
    }

    [Fact]
    public void Der_Header_liegt_im_geschützten_Payload()
    {
        var protector = new CapturingProtector();
        new FileSecretStore(_dir, protector).Set("a", [9, 9]);

        Assert.Equal(SecretBlobHeader.Length + 2, protector.LastPlaintext!.Length);
        Assert.Equal([9, 9], protector.LastPlaintext[SecretBlobHeader.Length..]);
    }

    [Fact]
    public void Manipulierter_Header_wird_abgelehnt()
    {
        // Angreifer mit Zugriff auf den Schutz erzeugt einen Blob ohne/mit falschem Header
        var protector = new FakeProtector();
        Directory.CreateDirectory(_dir);
        var entropy = Encoding.UTF8.GetBytes("SmbFileAuditMonitor.Secret:a");
        File.WriteAllBytes(Path.Combine(_dir, "a.secret"), protector.Protect([1, 2, 3, 4, 5, 6, 7, 8], entropy));

        Assert.Throws<CryptographicException>(() => _store.Get("a"));
    }

    [Theory]
    [InlineData(0)] // Magic
    [InlineData(4)] // Version
    [InlineData(5)] // Bereich
    public void Verändertes_Headerbyte_wird_abgelehnt(int index)
    {
        var protector = new CapturingProtector();
        new FileSecretStore(_dir, protector).Set("a", [1, 2]);
        var tampered = (byte[])protector.LastPlaintext!.Clone();
        tampered[index] ^= 0xFF;
        File.WriteAllBytes(Path.Combine(_dir, "a.secret"), protector.Protect(tampered, protector.LastEntropy!));

        Assert.Throws<CryptographicException>(() => _store.Get("a"));
    }

    [Fact]
    public void Header_ohne_Nutzdaten_wird_abgelehnt()
    {
        var protector = new CapturingProtector();
        new FileSecretStore(_dir, protector).Set("a", [1]);
        var headerOnly = protector.LastPlaintext![..SecretBlobHeader.Length];
        File.WriteAllBytes(Path.Combine(_dir, "a.secret"), protector.Protect(headerOnly, protector.LastEntropy!));

        Assert.Throws<CryptographicException>(() => _store.Get("a"));
    }

    // --- Reparse-Points / exklusiver Zugriff ---

    [Fact]
    public void Symbolischer_Link_als_Secret_Datei_wird_abgelehnt()
    {
        if (OperatingSystem.IsWindows())
            return; // Symlinks erfordern dort ein Privileg; Windows-Verhalten prüft #22
        _store.Set("real", [1]);
        File.CreateSymbolicLink(Path.Combine(_dir, "link.secret"), Path.Combine(_dir, "real.secret"));

        Assert.Throws<IOException>(() => _store.Get("link"));
        Assert.Throws<IOException>(() => _store.Set("link", [2]));
        Assert.Throws<IOException>(() => _store.Remove("link"));
        Assert.Equal([1], _store.Get("real"));
    }

    [Fact]
    public void Set_überschreibt_keinen_Link_auf_eine_fremde_Datei()
    {
        if (OperatingSystem.IsWindows())
            return;
        var outside = Path.Combine(Path.GetTempPath(), "sfam-outside-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(outside, "unberührt");
        try
        {
            Directory.CreateDirectory(_dir);
            File.CreateSymbolicLink(Path.Combine(_dir, "x.secret"), outside);

            Assert.Throws<IOException>(() => _store.Set("x", [7]));
            Assert.Equal("unberührt", File.ReadAllText(outside));
        }
        finally
        {
            File.Delete(outside);
        }
    }

    [Fact]
    public void Gleichzeitig_geöffnete_Datei_blockiert_den_Zugriff()
    {
        _store.Set("a", [1]);
        using var holder = new FileStream(Path.Combine(_dir, "a.secret"), FileMode.Open, FileAccess.Read, FileShare.None);

        Assert.Throws<IOException>(() => _store.Get("a"));
    }

    [Fact]
    public void Temporäre_Dateien_bleiben_nicht_zurück()
    {
        _store.Set("a", [1]);
        _store.Set("a", [2]);

        Assert.All(Directory.GetFiles(_dir), f => Assert.EndsWith(".secret", f, StringComparison.Ordinal));
    }

    [Fact]
    public void Schreiben_und_Lesen()
    {
        var key = RandomNumberGenerator.GetBytes(32);

        _store.Set("SubjectHmacKey", key);

        Assert.Equal(key, _store.Get("SubjectHmacKey"));
    }

    [Fact]
    public void Unbekanntes_Secret_liefert_null()
    {
        Assert.Null(_store.Get("fehlt"));
    }

    [Fact]
    public void Datei_enthält_keinen_Klartext()
    {
        _store.Set("AuditDb", Encoding.UTF8.GetBytes("Server=util02;Password=geheim"));

        var raw = File.ReadAllBytes(Assert.Single(Directory.GetFiles(_dir)));
        Assert.DoesNotContain("geheim", Encoding.UTF8.GetString(raw), StringComparison.Ordinal);
    }

    [Fact]
    public void Überschreiben_ersetzt_den_Wert()
    {
        _store.Set("a", [1]);
        _store.Set("a", [2]);

        Assert.Equal([2], _store.Get("a"));
        Assert.Single(Directory.GetFiles(_dir));
    }

    [Fact]
    public void Namen_sind_unabhängig_von_Groß_Kleinschreibung()
    {
        _store.Set("NotifyApiKey", [7]);

        Assert.Equal([7], _store.Get("notifyapikey"));
    }

    [Fact]
    public void Vertauschte_Blobs_werden_erkannt()
    {
        _store.Set("a", [1]);
        _store.Set("b", [2]);
        var files = Directory.GetFiles(_dir).OrderBy(f => f, StringComparer.Ordinal).ToArray();
        File.Copy(files[0], files[1], overwrite: true);

        Assert.ThrowsAny<CryptographicException>(() => _store.Get("b"));
    }

    [Fact]
    public void Entfernen()
    {
        _store.Set("a", [1]);

        Assert.True(_store.Remove("a"));
        Assert.False(_store.Remove("a"));
        Assert.Null(_store.Get("a"));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("../x")]
    [InlineData(@"a\b")]
    [InlineData("a/b")]
    [InlineData(".versteckt")]
    [InlineData("ä")]
    [InlineData("01234567890123456789012345678901234567890123456789012345678901234")]
    public void Ungültige_Namen_werden_abgelehnt(string name)
    {
        Assert.ThrowsAny<ArgumentException>(() => _store.Set(name, [1]));
        Assert.ThrowsAny<ArgumentException>(() => _store.Get(name));
    }

    [Fact]
    public void Leerer_Wert_wird_abgelehnt()
    {
        Assert.Throws<ArgumentException>(() => _store.Set("a", []));
    }

    /// <summary>Wie <see cref="FakeProtector"/>, merkt sich zusätzlich den zuletzt geschützten Klartext samt Entropie.</summary>
    private sealed class CapturingProtector : IBlobProtector
    {
        private readonly FakeProtector _inner = new();
        public byte[]? LastPlaintext { get; private set; }
        public byte[]? LastEntropy { get; private set; }

        public byte[] Protect(byte[] plaintext, byte[] entropy)
        {
            LastPlaintext = plaintext;
            LastEntropy = entropy;
            return _inner.Protect(plaintext, entropy);
        }

        public byte[] Unprotect(byte[] blob, byte[] entropy) => _inner.Unprotect(blob, entropy);
    }

    private sealed class RecordingGuard : ISecretDirectoryGuard
    {
        public List<string> Calls { get; } = [];
        public void EnsureSecure(string directory) => Calls.Add(directory);
    }

    private sealed class RejectingGuard : ISecretDirectoryGuard
    {
        public void EnsureSecure(string directory) => throw new InvalidOperationException("Secret-Verzeichnis unsicher.");
    }

    /// <summary>XOR-„Verschlüsselung“ mit Entropie-Präfix; wirft bei falscher Entropie wie DPAPI.</summary>
    private sealed class FakeProtector : IBlobProtector
    {
        public byte[] Protect(byte[] plaintext, byte[] entropy) =>
            [.. entropy.Length.ToString("D4", System.Globalization.CultureInfo.InvariantCulture).Select(c => (byte)c), .. entropy, .. plaintext.Select(b => (byte)(b ^ 0x5A))];

        public byte[] Unprotect(byte[] blob, byte[] entropy)
        {
            var len = int.Parse(Encoding.ASCII.GetString(blob, 0, 4), System.Globalization.CultureInfo.InvariantCulture);
            if (!blob.AsSpan(4, len).SequenceEqual(entropy))
                throw new CryptographicException("Entropie passt nicht.");
            return [.. blob.Skip(4 + len).Select(b => (byte)(b ^ 0x5A))];
        }
    }
}
