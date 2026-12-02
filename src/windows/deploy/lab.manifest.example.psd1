# Vorlage für install-lab.ps1. Als lab.manifest.psd1 kopieren und anpassen; lab.manifest.psd1 ist von git
# ausgeschlossen. Keine Geheimnisse eintragen: Passwörter und Schlüssel fragt install-lab.ps1 ab.
@{
    # Dienstkonto: Dienstbenutzer (Passwort wird abgefragt), gMSA (endet auf $) oder LocalSystem
    ServiceAccount         = 'DOMAENE\svc-sfam-watcher'

    # SQL-Server der Ledger-Datenbank mit Port
    SqlServer              = 'sqlserver.domaene.example,1433'
    Database               = 'FileAuditDb'
    SqlLogin               = 'sfam_watcher'

    # Nur bei selbstsigniertem Zertifikat des SQL-Servers (Lab) auf $true setzen
    TrustServerCertificate = $false

    Environment            = 'Development'
    PublishPath            = 'watcher'
    StartService           = $true

    # $true: zufällige HMAC-Schlüssel nur für diesen Server (Lab). $false: Schlüssel werden abgefragt.
    GenerateHmacKeys       = $true
}
