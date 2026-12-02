using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WatcherService.Tests.Secrets;

/// <summary>
/// Prüfung der gesamten Pfadkette von der Vertrauenswurzel (ProgramData) bis zum Secret-Verzeichnis:
/// keine Reparse-Points, Besitzer SYSTEM/Administratoren, keine fremden Schreibrechte unterhalb der Wurzel.
/// </summary>
public class SecretPathChainTests
{
    private const string Service = "S-1-5-80-1234567890-1-2-3-4";
    private const string Users = "S-1-5-32-545";
    private const string Root = @"C:\ProgramData";
    private const string Mid = @"C:\ProgramData\SmbFileAuditMonitor";
    private const string Leaf = @"C:\ProgramData\SmbFileAuditMonitor\secrets";
    private readonly SecretDirectoryPolicy _policy = new(Service);

    private static SecretAce[] OwnAces() =>
    [
        new(SecretDirectoryPolicy.SystemSid, true, false),
        new(SecretDirectoryPolicy.AdministratorsSid, true, false),
        new(Service, true, false),
    ];

    private static SecretDirectoryAcl Protected() => new(SecretDirectoryPolicy.AdministratorsSid, true, OwnAces());

    private static SecretPathNode Node(string path, bool reparse = false, string owner = SecretDirectoryPolicy.SystemSid, params SecretAce[] extra) =>
        new(path, reparse, new SecretDirectoryAcl(owner, false, [.. OwnAces(), .. extra]));

    private static SecretPathNode[] GoodChain() =>
    [
        Node(Root, extra: new SecretAce(Users, true, true)), // ProgramData: Benutzer dürfen lesen/anlegen (Standard)
        Node(Mid),
        new(Leaf, false, Protected()),
    ];

    // --- Pfadkette ---

    [Fact]
    public void Kette_reicht_von_der_Wurzel_bis_zum_Verzeichnis()
    {
        Assert.Equal([Root, Mid, Leaf], SecretPathChain.PathsFromRoot(Root, Leaf));
    }

    [Theory]
    [InlineData(@"C:\ProgramData\", @"C:\ProgramData\SmbFileAuditMonitor\secrets\")]
    [InlineData(@"c:\programdata", @"C:\PROGRAMDATA\SmbFileAuditMonitor\secrets")]
    public void Kette_ignoriert_Groß_Kleinschreibung_und_Schlusstrenner(string root, string dir)
    {
        Assert.Equal(3, SecretPathChain.PathsFromRoot(root, dir).Count);
    }

    [Theory]
    [InlineData(@"C:\ProgramData")] // gleich der Wurzel
    [InlineData(@"C:\ProgramDataEvil\secrets")] // nur Präfix, kein Unterordner
    [InlineData(@"D:\secrets")]
    [InlineData(@"C:\ProgramData\..\Users\x")]
    [InlineData(@"C:\ProgramData\.\x")]
    public void Kette_verweigert_Pfade_außerhalb_der_Wurzel(string dir)
    {
        Assert.Throws<ArgumentException>(() => SecretPathChain.PathsFromRoot(Root, dir));
    }

    // --- Richtlinie über die Kette ---

    [Fact]
    public void Gültige_Kette_hat_keine_Verstöße()
    {
        Assert.Empty(_policy.ValidateChain(GoodChain()));
        _policy.ThrowIfInvalidChain(GoodChain());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void Reparse_Point_in_jedem_Glied_ist_ein_Verstoß(int index)
    {
        var chain = GoodChain();
        chain[index] = chain[index] with { IsReparsePoint = true };

        var violation = Assert.Single(_policy.ValidateChain(chain), v => v.Contains("Reparse", StringComparison.Ordinal));
        Assert.Contains(chain[index].Path, violation, StringComparison.Ordinal);
    }

    [Fact]
    public void Fremder_Besitzer_eines_Zwischenordners_ist_ein_Verstoß()
    {
        var chain = GoodChain();
        chain[1] = Node(Mid, owner: Users);

        Assert.Contains(_policy.ValidateChain(chain), v => v.Contains("Besitzer", StringComparison.Ordinal) && v.Contains(Mid, StringComparison.Ordinal));
    }

    [Fact]
    public void Fremder_Besitzer_der_Wurzel_ist_ein_Verstoß()
    {
        var chain = GoodChain();
        chain[0] = Node(Root, owner: Users);

        Assert.Contains(_policy.ValidateChain(chain), v => v.Contains("Besitzer", StringComparison.Ordinal));
    }

    [Fact]
    public void Schreibrecht_fremder_Konten_auf_einem_Zwischenordner_ist_ein_Verstoß()
    {
        var chain = GoodChain();
        chain[1] = Node(Mid, extra: new SecretAce(Users, IsAllow: true, IsInherited: false, AccessMask: SecretAccessMask.FullControl));

        Assert.Contains(_policy.ValidateChain(chain), v => v.Contains(Users, StringComparison.Ordinal) && v.Contains(Mid, StringComparison.Ordinal));
    }

    [Fact]
    public void Nur_Leserecht_fremder_Konten_auf_einem_Zwischenordner_ist_erlaubt()
    {
        var chain = GoodChain();
        chain[1] = Node(Mid, extra: new SecretAce(Users, IsAllow: true, IsInherited: true, AccessMask: 0x1200A9));

        Assert.Empty(_policy.ValidateChain(chain));
    }

    [Theory]
    [InlineData(0x10000000)] // GENERIC_ALL
    [InlineData(0x40000000)] // GENERIC_WRITE
    [InlineData(0x02000000)] // MAXIMUM_ALLOWED
    [InlineData(0x01000000)] // ACCESS_SYSTEM_SECURITY
    public void Generische_Rechte_auf_einem_Zwischenordner_sind_ein_Verstoß(int mask)
    {
        var chain = GoodChain();
        chain[1] = Node(Mid, extra: new SecretAce(Users, true, false, mask));

        Assert.Contains(_policy.ValidateChain(chain), v => v.Contains(Users, StringComparison.Ordinal));
    }

    [Fact]
    public void Die_Wurzel_selbst_wird_nicht_auf_ACEs_geprüft()
    {
        var chain = GoodChain();
        chain[0] = Node(Root, extra: new SecretAce(Users, true, false, AccessMask: SecretAccessMask.FullControl));

        Assert.Empty(_policy.ValidateChain(chain));
    }

    [Fact]
    public void Das_Secret_Verzeichnis_selbst_unterliegt_der_strengen_ACL_Prüfung()
    {
        var chain = GoodChain();
        chain[2] = new SecretPathNode(Leaf, false, new SecretDirectoryAcl(SecretDirectoryPolicy.AdministratorsSid, true, [.. OwnAces(), new SecretAce(Users, true, false, AccessMask: 0x1200A9)]));

        Assert.Contains(_policy.ValidateChain(chain), v => v.Contains(Users, StringComparison.Ordinal));
    }

    [Fact]
    public void Verweigerung_nennt_den_Pfad_auf_Deutsch()
    {
        var chain = GoodChain();
        chain[1] = chain[1] with { IsReparsePoint = true };

        var ex = Assert.Throws<InvalidOperationException>(() => _policy.ThrowIfInvalidChain(chain));
        Assert.Contains("Secret-Verzeichnis", ex.Message, StringComparison.Ordinal);
        Assert.Contains(Mid, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Leere_Kette_wird_abgelehnt()
    {
        Assert.Throws<ArgumentException>(() => _policy.ValidateChain([]));
    }

    // --- Wächter mit Inspektor ---

    [Fact]
    public void Wächter_legt_fehlende_Glieder_von_oben_nach_unten_an_und_prüft_sie()
    {
        var inspector = new FakeInspector(Protected, Node(Root));
        var guard = new ChainValidatingSecretDirectoryGuard(Root, _policy, inspector);

        guard.EnsureSecure(Leaf);

        Assert.Equal([Mid, Leaf], inspector.Created);
    }

    [Fact]
    public void Wächter_legt_nichts_an_wenn_alles_existiert()
    {
        var inspector = new FakeInspector(Protected, GoodChain());
        var guard = new ChainValidatingSecretDirectoryGuard(Root, _policy, inspector);

        guard.EnsureSecure(Leaf);

        Assert.Empty(inspector.Created);
    }

    [Fact]
    public void Wächter_steigt_nicht_unter_einen_Reparse_Point_ab()
    {
        var inspector = new FakeInspector(Protected, Node(Root), Node(Mid, reparse: true));
        var guard = new ChainValidatingSecretDirectoryGuard(Root, _policy, inspector);

        var ex = Assert.Throws<InvalidOperationException>(() => guard.EnsureSecure(Leaf));

        Assert.Contains("Reparse", ex.Message, StringComparison.Ordinal);
        Assert.Empty(inspector.Created);
    }

    [Fact]
    public void Wächter_verlangt_eine_vorhandene_Wurzel()
    {
        var inspector = new FakeInspector(Protected);
        var guard = new ChainValidatingSecretDirectoryGuard(Root, _policy, inspector);

        Assert.Throws<InvalidOperationException>(() => guard.EnsureSecure(Leaf));
        Assert.Empty(inspector.Created);
    }

    [Fact]
    public void Wächter_verweigert_ein_vorhandenes_unsicheres_Secret_Verzeichnis()
    {
        var inspector = new FakeInspector(Protected, Node(Root), Node(Mid), Node(Leaf, extra: new SecretAce(Users, true, false)));
        var guard = new ChainValidatingSecretDirectoryGuard(Root, _policy, inspector);

        Assert.Throws<InvalidOperationException>(() => guard.EnsureSecure(Leaf));
    }

    [Fact]
    public void Wächter_verweigert_Pfade_außerhalb_der_Wurzel()
    {
        var guard = new ChainValidatingSecretDirectoryGuard(Root, _policy, new FakeInspector(Protected, Node(Root)));

        Assert.Throws<InvalidOperationException>(() => guard.EnsureSecure(@"D:\anderswo\secrets"));
    }

    private sealed class FakeInspector : ISecretPathInspector
    {
        private readonly Dictionary<string, SecretPathNode> _nodes;
        private readonly Func<SecretDirectoryAcl> _newAcl;

        public FakeInspector(Func<SecretDirectoryAcl> newAcl, params SecretPathNode[] existing)
        {
            _newAcl = newAcl;
            _nodes = existing.ToDictionary(n => n.Path, StringComparer.OrdinalIgnoreCase);
        }

        public List<string> Created { get; } = [];

        public SecretPathNode? Inspect(string path) => _nodes.GetValueOrDefault(path);

        public void CreateProtected(string path)
        {
            Created.Add(path);
            // Neu angelegte Glieder tragen die geschützte DACL; Zwischenordner brauchen nur gültige Besitzer/ACEs
            _nodes[path] = new SecretPathNode(path, false, _newAcl());
        }
    }
}
