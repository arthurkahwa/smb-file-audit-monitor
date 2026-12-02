@{
    # ==========================================================================
    # SMB FILE AUDIT MONITOR — DEPLOYMENT MANIFEST
    #
    # The single file you edit before running install-all.ps1.
    #
    # TOPOLOGY NOTE:
    #   Production: three separate box roles — IIS/WebApp host, SQL host, and
    #   one-or-more file servers — all distinct machines.
    #   lab.local: the Windows-side roles (WebApp + Watcher + monitored shares)
    #   collapse onto ONE machine — set WebApp.ComputerName and the single
    #   FileServers[0].ComputerName to the same host. SQL stays separate even
    #   in lab: a Dockerized SQL Server 2022 container on its own Ubuntu box,
    #   reached over the network like any other SQL host, just with SQL-login
    #   auth instead of Integrated Security (no AD machine account in a
    #   non-domain-joined Linux container).
    #
    # Copy this file per environment, e.g. deployment.lab.psd1 / deployment.prod.psd1
    # ==========================================================================

    Environment = "Production"                      # "Development" or "Production" — selects appsettings.<X>.json
    DomainName  = "ap-architekten.local"             # must match appsettings.<Environment>.json ActiveDirectory:DomainName

    SqlHost = @{
        ComputerName        = "sql01.ap-architekten.local"   # lab: the Ubuntu docker host, e.g. "labsql.lab.local"
        InitScriptLocalPath = "..\database\init-database.sql"  # relative to this manifest's folder; run with sqlcmd from THIS workstation
        # "Integrated" (production — AD service accounts, no password anywhere)
        # or "SqlLogin" (lab — Dockerized SQL has no AD machine account).
        AuthMode            = "Integrated"
        SqlLoginUser        = ""                             # only used when AuthMode = "SqlLogin", e.g. "sfam_webapp"
    }

    WebApp = @{
        ComputerName           = "auditapp.ap-architekten.local"
        SiteName               = "SmbFileAuditMonitor"
        AppPoolName             = "SmbFileAuditMonitor-Pool"   # omit to let install-webapp.ps1 derive "<SiteName>-Pool"
        PublishPath            = "C:\Deploy\webapp-publish"    # where YOU published the WebApp project to, on the admin workstation
        InstallPath            = "C:\inetpub\SmbFileAuditMonitor"
        HttpsPort              = 443
        # Thumbprint (not Subject — IIS bindings bind by thumbprint) of the
        # cert already issued to this host and sitting in Cert:\LocalMachine\My.
        # install-all.ps1 does not issue certificates.
        CertificateThumbprint  = "REPLACE_WITH_ACTUAL_THUMBPRINT"
        # Domain service account the IIS app pool runs as — needs to be a real
        # AD identity (not ApplicationPoolIdentity) for Integrated Security to
        # SQL to work, and should already hold SQL role_webapp (one-time DB
        # administration — install-all.ps1 does not grant SQL roles).
        AppPoolIdentityUser    = "AP-ARCHITEKTEN\svc-sfam-web"
    }

    FileServers = @(
        @{
            ComputerName           = "fs01.ap-architekten.local"   # lab: same host as WebApp.ComputerName
            DisplayName            = "FS01"
            WatcherPublishPath     = "C:\Deploy\watcher-publish"   # where YOU published the WatcherService project to, locally
            WatcherInstallPath     = "C:\Program Files\SmbFileAuditMonitor\Watcher"
            ServiceName            = "SmbFileAuditMonitor"
            EnableFileShareAuditing = $false         # mirrors MonitoredServer.EnableFileShareAuditing toggle in the web app
            MonitoredShares        = @(
                "D:\Shares\Finance",
                "D:\Shares\HR",
                "D:\Shares\Legal"
            )
        }
        # Add one hashtable per file server. In lab.local there is normally
        # just this one entry, pointed at the same single Windows box as WebApp.
    )

    WebAppNotifyUrlTemplate = "https://auditapp.ap-architekten.local/api/notify"
    # Used verbatim as WatcherSettings:WebAppNotifyUrl on every watcher — must
    # already match appsettings.<Environment>.json; install-all.ps1 does not
    # override the shipped config, it just needs this value to pass through.
}
