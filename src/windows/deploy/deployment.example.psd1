# Bereitstellungsmanifest für install-all.ps1 – einzige Eingabe des Installers. Je Umgebung eine Kopie
# (z. B. deployment.lab.psd1, deployment.prod.psd1); dieselben Binärdateien und Skripte für alle Umgebungen.
# Keine Geheimnisse: Dienste laufen unter gMSAs, SQL mit Integrated Security, Schlüssel erzeugt der Installer.
# Domänen-, LDAP- und UPN-Werte liest der Installer zur Laufzeit aus dem AD.
@{
    # Anzeigename der Umgebung (nur Protokoll)
    Name        = 'domaene.example'
    # DOTNET_ENVIRONMENT/ASPNETCORE_ENVIRONMENT: in allen Freigabeumgebungen Production (Lab = Produktionsbedingungen)
    Environment = 'Production'

    Sql = @{
        Server                 = 'sql.domaene.example,1433'
        Database               = 'FileAuditDb'
        # Nur $true, wenn das Zertifikat des SQL Servers nicht von einer vertrauenswürdigen CA stammt
        TrustServerCertificate = $false
    }

    Accounts = @{
        # gMSA des App-Pools (sAMAccountName ohne $, höchstens 15 Zeichen); nur der Web-Host darf es abrufen
        WebAppGmsa = 'sfam-web'
    }

    WebApp = @{
        ComputerName        = 'WEB01'                       # NetBIOS-Name des IIS-Hosts
        HostName            = 'auditapp.domaene.example'    # DNS-Name der Web-App (A-Record auf den IIS-Host)
        HttpsPort           = 443
        CertificateTemplate = 'WebServer'                   # Vorlage der Unternehmens-CA, falls kein gültiges Zertifikat vorhanden
        SiteName            = 'SmbFileAuditMonitor'
        InstallPath         = 'C:\inetpub\SmbFileAuditMonitor'
        DigestStorageTarget = '\\FS01\sfam-digests'         # Write-once-Ablage der Ledger-Digests (\\host\freigabe)
    }

    FileServers = @(
        @{
            ComputerName            = 'FS01'
            DisplayName             = 'FS01'
            WatcherGmsa             = 'sfam-w-fs01'          # je Dateiserver ein eigenes gMSA
            Shares                  = @('Projekte', 'Verwaltung')  # Freigabenamen; lokale Pfade liest der Installer
            EnableFileShareAuditing = $false
        }
    )

    # Optional: Paths:LogDirectory des Watchers (leer = <Datenverzeichnis>\logs)
    LogDirectory = ''
}
