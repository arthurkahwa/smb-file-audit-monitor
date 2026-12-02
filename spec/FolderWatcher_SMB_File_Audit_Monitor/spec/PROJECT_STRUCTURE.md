# Project Scaffolding — SmbFileAuditMonitor.sln

> **Platform note (spec Component 0.5).** Code is authored on a **macOS workstation
> that is not domain-joined**, with network access to the `lab.local` DC.
> - `Shared`, `ML`, and all engine test projects target **`net8.0`** and must build
>   and test cleanly on macOS. If one of them fails to build on the Mac, a
>   Windows-only API has leaked into shared code — that is a defect.
> - Only `WatcherService` targets **`net8.0-windows`**. It compiles on the Mac but
>   **cannot run** there (Event Log + SACL are Windows-only); run it on a Windows
>   host in `lab.local`.
> - The **iPad app requires the Mac** (Xcode), so this is inherently a two-machine
>   workflow: Mac for authoring/iOS/unit tests, Windows lab host for anything
>   touching Windows security APIs.
> - **No Azure packages** anywhere — this is a fully on-premises deployment.

## Directory Structure

```
SmbFileAuditMonitor/
├── src/
│   ├── ios/
│   └── windows/
│       ├── SmbFileAuditMonitor.sln
│       ├── SmbFileAuditMonitor.Shared/
│       │   ├── SmbFileAuditMonitor.Shared.csproj
│       │   ├── Models/
│       │   │   ├── DataSubject.cs
│       │   │   ├── MonitoredServer.cs
│       │   │   ├── MonitoredShare.cs
│       │   │   ├── FileAuditEvent.cs
│       │   │   ├── FileAuditEventScore.cs
│       │   │   ├── DeadLetterEvent.cs
│       │   │   ├── ReconciliationScanRecord.cs
│       │   │   ├── AuditConfigCheckRecord.cs
│       │   │   ├── AppAuditLog.cs
│       │   │   ├── DataSubjectRequest.cs
│       │   │   ├── RetentionPolicy.cs
│       │   │   ├── LedgerVerificationRecord.cs
│       │   │   ├── EventLogScrubRecord.cs
│       │   │   └── MlModelMetadata.cs
│       │   ├── DTOs/
│       │   │   ├── FileAuditEventDto.cs
│       │   │   ├── MonitoredServerDto.cs
│       │   │   ├── MonitoredShareDto.cs
│       │   │   ├── DataSubjectRequestDto.cs
│       │   │   └── ... (other DTOs)
│       │   ├── Data/
│       │   │   ├── FileAuditDbContext.cs
│       │   │   └── EntityConfigurations/ (EF Fluent API configs)
│       │   ├── Migrations/
│       │   └── Abstractions/ (interfaces for shared services)
│       │
│       ├── SmbFileAuditMonitor.ML/
│       │   ├── SmbFileAuditMonitor.ML.csproj
│       │   ├── Models/
│       │   │   ├── AnomalyDetector.cs
│       │   │   ├── RiskClassifier.cs
│       │   │   ├── TimeSeriesForecast.cs
│       │   │   ├── UserBehaviorProfiler.cs
│       │   │   └── SensitiveFileClassifier.cs
│       │   ├── Training/
│       │   │   └── ModelTrainer.cs
│       │   └── Interfaces/
│       │       └── IMLModel.cs
│       │
│       ├── SmbFileAuditMonitor.WatcherService/
│       │   ├── SmbFileAuditMonitor.WatcherService.csproj
│       │   ├── Program.cs
│       │   ├── Worker.cs
│       │   ├── Services/
│       │   │   ├── IFileSystemWatcher.cs / FileSystemWatcherService.cs
│       │   │   ├── ISecurityEventLogReader.cs / SecurityEventLogReader.cs
│       │   │   └── IWatcherHealthService.cs / WatcherHealthService.cs
│       │   ├── CollectionEngine/
│       │   │   ├── IPathNormalizer.cs / PathNormalizer.cs
│       │   │   ├── IActionDecoder.cs / ActionDecoder.cs
│       │   │   ├── IEventCoalescer.cs / EventCoalescer.cs
│       │   │   ├── ICorrelator.cs / Correlator.cs
│       │   │   ├── ISaclVerifier.cs / SaclVerifier.cs
│       │   │   ├── IReconciliationScanner.cs / ReconciliationScanner.cs
│       │   │   ├── IDurableSpool.cs / DurableSpool.cs
│       │   │   └── IEventDeduplicator.cs / EventDeduplicator.cs
│       │   ├── EventLogScrubber/
│       │   │   └── EventLogScrubber.cs
│       │   ├── Configuration/
│       │   │   └── CollectionEngineOptions.cs (+ all nested options classes)
│       │   └── appsettings.json (service-specific overrides)
│       │
│       └── SmbFileAuditMonitor.WebApp/
│           ├── SmbFileAuditMonitor.WebApp.csproj
│           ├── Program.cs
│           ├── Pages/
│           │   ├── Shared/ (_Layout.cshtml, _ViewStart.cshtml)
│           │   ├── Dashboard.cshtml.cs / Dashboard.cshtml
│           │   ├── Servers.cshtml.cs / Servers.cshtml
│           │   ├── Shares.cshtml.cs / Shares.cshtml
│           │   ├── MlInsights.cshtml.cs / MlInsights.cshtml
│           │   ├── EventLog.cshtml.cs / EventLog.cshtml
│           │   ├── Security.cshtml.cs / Security.cshtml
│           │   ├── Privacy.cshtml.cs / Privacy.cshtml
│           │   ├── Operations.cshtml.cs / Operations.cshtml
│           │   └── Settings.cshtml.cs / Settings.cshtml
│           ├── wwwroot/
│           │   ├── css/
│           │   │   ├── theme.css (design-system, dark/light)
│           │   │   ├── layout.css
│           │   │   └── responsive.css
│           │   ├── js/
│           │   │   ├── site.js (global utilities)
│           │   │   ├── signalr-connection.js
│           │   │   ├── dashboard.js
│           │   │   ├── live-feed.js
│           │   │   └── charts.js (Chart.js integration)
│           │   └── lib/ (third-party libs: Chart.js, SignalR client)
│           ├── Services/
│           │   ├── IEventService.cs / EventService.cs
│           │   ├── IServerService.cs / ServerService.cs
│           │   ├── IShareService.cs / ShareService.cs
│           │   ├── IMlService.cs / MlService.cs
│           │   ├── ILedgerService.cs / LedgerService.cs
│           │   ├── IPrivacyService.cs / PrivacyService.cs
│           │   ├── IReconciliationService.cs / ReconciliationService.cs
│           │   └── IObservabilityService.cs / ObservabilityService.cs
│           ├── Hubs/
│           │   └── AuditHub.cs
│           ├── API/
│           │   ├── EventsController.cs
│           │   ├── ServersController.cs
│           │   ├── SharesController.cs
│           │   ├── MlController.cs
│           │   ├── LedgerController.cs
│           │   ├── PrivacyController.cs
│           │   ├── OpsController.cs
│           │   ├── HealthController.cs
│           │   └── AuthController.cs
│           ├── Middleware/
│           │   ├── GlobalExceptionHandlerMiddleware.cs
│           │   ├── AuthorizationMiddleware.cs
│           │   └── AuditLoggingMiddleware.cs
│           ├── Configuration/
│           │   ├── ServicesConfiguration.cs
│           │   ├── AuthenticationConfiguration.cs
│           │   └── SignalRConfiguration.cs
│           └── appsettings.json (local overrides)
│
├── tests/
│   ├── SmbFileAuditMonitor.Shared.Tests/
│   │   ├── SmbFileAuditMonitor.Shared.Tests.csproj
│   │   └── EntityTests/ (EF Core model tests)
│   │
│   ├── SmbFileAuditMonitor.ML.Tests/
│   │   ├── SmbFileAuditMonitor.ML.Tests.csproj
│   │   ├── AnomalyDetectorTests.cs
│   │   └── RiskClassifierTests.cs
│   │
│   ├── SmbFileAuditMonitor.WatcherService.Tests/
│   │   ├── SmbFileAuditMonitor.WatcherService.Tests.csproj
│   │   ├── PathNormalizerTests.cs
│   │   ├── ActionDecoderTests.cs
│   │   ├── EventCoalescerTests.cs
│   │   ├── CorrelatorTests.cs (HIGHEST PRIORITY — table-driven, collision scenarios)
│   │   ├── SaclVerifierTests.cs
│   │   ├── DurableSpoolTests.cs
│   │   └── EventDeduplicatorTests.cs
│   │
│   ├── SmbFileAuditMonitor.WebApp.Tests/
│   │   ├── SmbFileAuditMonitor.WebApp.Tests.csproj
│   │   ├── API/
│   │   │   ├── EventsControllerTests.cs
│   │   │   ├── PrivacyControllerTests.cs
│   │   │   └── ... (one per controller)
│   │   └── Services/
│   │       └── ... (service unit tests)
│   │
│   ├── SmbFileAuditMonitor.IntegrationTests/
│   │   ├── SmbFileAuditMonitor.IntegrationTests.csproj
│   │   ├── Fixtures/
│   │   │   ├── TestDatabaseFixture.cs (Testcontainers SQL 2022)
│   │   │   └── TestServerFixture.cs
│   │   ├── LedgerTests.cs (ledger INSERT-only, UPDATE/DELETE rejected, verify)
│   │   ├── IdempotencyTests.cs (replay batch, zero duplicates)
│   │   ├── DurableSpoolRecoveryTests.cs (kill mid-flush, restart, zero loss)
│   │   ├── GdprComplianceTests.cs (explicit, no raw usernames, erasure works, DSAR correct)
│   │   ├── ApiAuthorizationTests.cs (scoped access, out-of-scope forbidden)
│   │   └── ReconciliationTests.cs (downtime → gap events reconstructed)
│   │
│   ├── SmbFileAuditMonitor.LoadTests/
│   │   ├── SmbFileAuditMonitor.LoadTests.csproj
│   │   └── LoadScenarios.cs (NBomber or k6 harness)
│   │
│   └── SmbFileAuditMonitor.E2E.Tests/
│       ├── SmbFileAuditMonitor.E2E.Tests.csproj
│       ├── PlaywrightFixtures.cs
│       ├── LoginFlow.cs
│       ├── LiveFeedFlow.cs
│       ├── AccessibilityTests.cs (axe + WCAG AA)
│       └── KeyboardNavigationTests.cs
│
├── ios/
│   └── SmbFileAuditMonitor/
│       ├── SmbFileAuditMonitor.xcodeproj/
│       ├── SmbFileAuditMonitor/
│       │   ├── App.swift
│       │   ├── Views/
│       │   │   ├── ContentView.swift
│       │   │   ├── LoginView.swift
│       │   │   ├── DashboardView.swift
│       │   │   ├── LiveFeedView.swift
│       │   │   ├── ServersView.swift
│       │   │   ├── SharesView.swift
│       │   │   ├── MlInsightsView.swift
│       │   │   ├── EventLogView.swift
│       │   │   ├── SecurityView.swift
│       │   │   ├── PrivacyView.swift
│       │   │   └── OperationsView.swift
│       │   ├── Services/
│       │   │   ├── AuthService.swift
│       │   │   ├── SignalRService.swift
│       │   │   ├── ApiService.swift
│       │   │   └── CacheService.swift (SwiftData)
│       │   ├── Models/
│       │   ├── Utils/
│       │   └── Themes/
│       ├── SmbFileAuditMonitorTests/
│       └── Package.swift (SwiftUI dependencies, Charts, SignalR-Client-Swift)
│
├── sql/
│   ├── init-database.sql
│   └── migrations/ (if using SQL scripts alongside EF)
│
├── docs/
│   ├── README.md
│   ├── deployment-guide.md
│   ├── privacy-guide.md (with DPIA/ROPA templates)
│   ├── operations-guide.md
│   ├── security-guide.md
│   ├── testing-guide.md
│   ├── design-system.md
│   ├── configuration-guide.md
│   ├── ipad-app-guide.md
│   └── ml-guide.md
│
├── .github/
│   └── workflows/
│       └── ci.yml (GitHub Actions: build, test, GDPR compliance, a11y, coverage gate)
│
├── appsettings.template.json
├── install-service.ps1
└── .gitignore
```

---

## .csproj File Scaffolding

### SmbFileAuditMonitor.Shared.csproj

```xml
<Project Sdk="Microsoft.NET.Sdk">

  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <RootNamespace>SmbFileAuditMonitor.Shared</RootNamespace>
    <AssemblyName>SmbFileAuditMonitor.Shared</AssemblyName>
    <Nullable>enable</Nullable>
    <LangVersion>12</LangVersion>
  </PropertyGroup>

  <ItemGroup>
    <PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" />
    <PackageReference Include="Microsoft.EntityFrameworkCore.SqlServer" Version="8.0.0" />
    <PackageReference Include="Microsoft.EntityFrameworkCore.Design" Version="8.0.0" />
  </ItemGroup>

</Project>
```

### SmbFileAuditMonitor.ML.csproj

```xml
<Project Sdk="Microsoft.NET.Sdk">

  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <RootNamespace>SmbFileAuditMonitor.ML</RootNamespace>
    <Nullable>enable</Nullable>
    <LangVersion>12</LangVersion>
  </PropertyGroup>

  <ItemGroup>
    <PackageReference Include="Microsoft.ML" Version="3.0.0" />
    <PackageReference Include="Microsoft.ML.TimeSeries" Version="3.0.0" />
    <PackageReference Include="Microsoft.Extensions.ML" Version="3.0.0" />
  </ItemGroup>

  <ItemGroup>
    <ProjectReference Include="..\SmbFileAuditMonitor.Shared\SmbFileAuditMonitor.Shared.csproj" />
  </ItemGroup>

</Project>
```

### SmbFileAuditMonitor.WatcherService.csproj

```xml
<Project Sdk="Microsoft.NET.Sdk.Worker">

  <PropertyGroup>
    <!-- net8.0-windows: this project hosts Windows-only adapters (Event Log,
         SACL, NetShareGetInfo). It COMPILES on the macOS workstation but
         CANNOT RUN there — deploy to a Windows host in lab.local to run it.
         Keep all engine LOGIC in Shared/net8.0 so it stays testable on the Mac. -->
    <TargetFramework>net8.0-windows</TargetFramework>
    <RootNamespace>SmbFileAuditMonitor.WatcherService</RootNamespace>
    <Nullable>enable</Nullable>
    <LangVersion>12</LangVersion>
    <EnableWindowsTargeting>true</EnableWindowsTargeting>
  </PropertyGroup>

  <ItemGroup>
    <PackageReference Include="Microsoft.Extensions.Hosting" Version="8.0.0" />
    <PackageReference Include="Microsoft.Extensions.Hosting.WindowsServices" Version="8.0.0" />
    <PackageReference Include="Microsoft.EntityFrameworkCore.SqlServer" Version="8.0.0" />
    <PackageReference Include="Polly" Version="8.2.0" />
    <PackageReference Include="Polly.Extensions.Http" Version="3.0.0" />
    <PackageReference Include="Microsoft.Data.Sqlite" Version="8.0.0" />
    <PackageReference Include="Serilog" Version="3.1.1" />
    <PackageReference Include="Serilog.Extensions.Hosting" Version="8.0.0" />
    <PackageReference Include="Serilog.Sinks.Console" Version="5.0.1" />
    <PackageReference Include="Serilog.Sinks.File" Version="5.0.0" />
    <PackageReference Include="OpenTelemetry.Exporter.Console" Version="1.7.0" />
    <PackageReference Include="OpenTelemetry.Extensions.Hosting" Version="1.7.0" />
  </ItemGroup>

  <ItemGroup>
    <ProjectReference Include="..\SmbFileAuditMonitor.Shared\SmbFileAuditMonitor.Shared.csproj" />
    <ProjectReference Include="..\SmbFileAuditMonitor.ML\SmbFileAuditMonitor.ML.csproj" />
  </ItemGroup>

</Project>
```

### SmbFileAuditMonitor.WebApp.csproj

```xml
<Project Sdk="Microsoft.NET.Sdk.Web">

  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <RootNamespace>SmbFileAuditMonitor.WebApp</RootNamespace>
    <Nullable>enable</Nullable>
    <LangVersion>12</LangVersion>
  </PropertyGroup>

  <ItemGroup>
    <PackageReference Include="Microsoft.AspNetCore.Authentication.Negotiate" Version="8.0.0" />
    <PackageReference Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="8.0.0" />
    <PackageReference Include="Microsoft.AspNetCore.SignalR" Version="1.1.0" />
    <PackageReference Include="Microsoft.AspNetCore.SignalR.StackExchangeRedis" Version="8.0.0" />
    <PackageReference Include="System.DirectoryServices.Protocols" Version="8.0.0" />
    <PackageReference Include="FluentValidation.AspNetCore" Version="11.3.0" />
    <PackageReference Include="Microsoft.AspNetCore.RateLimiting" Version="8.0.0" />
    <PackageReference Include="AspNetCore.HealthChecks.SqlServer" Version="8.0.0" />
    <PackageReference Include="Serilog.AspNetCore" Version="8.0.0" />
    <PackageReference Include="OpenTelemetry.Extensions.Hosting" Version="1.7.0" />
    <PackageReference Include="QuestPDF" Version="2024.1.0" />
  </ItemGroup>

  <ItemGroup>
    <ProjectReference Include="..\SmbFileAuditMonitor.Shared\SmbFileAuditMonitor.Shared.csproj" />
    <ProjectReference Include="..\SmbFileAuditMonitor.ML\SmbFileAuditMonitor.ML.csproj" />
  </ItemGroup>

</Project>
```

### SmbFileAuditMonitor.WatcherService.Tests.csproj

```xml
<Project Sdk="Microsoft.NET.Sdk">

  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <IsTestProject>true</IsTestProject>
    <Nullable>enable</Nullable>
  </PropertyGroup>

  <ItemGroup>
    <PackageReference Include="xunit" Version="2.6.6" />
    <PackageReference Include="xunit.runner.visualstudio" Version="2.5.6" />
    <PackageReference Include="FluentAssertions" Version="6.12.0" />
    <PackageReference Include="Moq" Version="4.20.70" />
  </ItemGroup>

  <ItemGroup>
    <ProjectReference Include="..\SmbFileAuditMonitor.WatcherService\SmbFileAuditMonitor.WatcherService.csproj" />
  </ItemGroup>

</Project>
```

### SmbFileAuditMonitor.IntegrationTests.csproj

```xml
<Project Sdk="Microsoft.NET.Sdk">

  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <IsTestProject>true</IsTestProject>
    <Nullable>enable</Nullable>
  </PropertyGroup>

  <ItemGroup>
    <PackageReference Include="xunit" Version="2.6.6" />
    <PackageReference Include="xunit.runner.visualstudio" Version="2.5.6" />
    <PackageReference Include="FluentAssertions" Version="6.12.0" />
    <PackageReference Include="Moq" Version="4.20.70" />
    <PackageReference Include="Testcontainers.MsSql" Version="3.4.0" />
    <PackageReference Include="Microsoft.AspNetCore.Mvc.Testing" Version="8.0.0" />
    <PackageReference Include="Microsoft.Playwright" Version="1.40.0" />
    <PackageReference Include="Deque.AxeCore.Playwright" Version="1.3.0" />
  </ItemGroup>

  <ItemGroup>
    <ProjectReference Include="..\SmbFileAuditMonitor.WebApp\SmbFileAuditMonitor.WebApp.csproj" />
    <ProjectReference Include="..\SmbFileAuditMonitor.WatcherService\SmbFileAuditMonitor.WatcherService.csproj" />
  </ItemGroup>

</Project>
```

### SmbFileAuditMonitor.LoadTests.csproj

```xml
<Project Sdk="Microsoft.NET.Sdk">

  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <IsTestProject>true</IsTestProject>
    <Nullable>enable</Nullable>
  </PropertyGroup>

  <ItemGroup>
    <PackageReference Include="NBomber" Version="5.0.0" />
    <PackageReference Include="NBomber.Http" Version="5.0.0" />
  </ItemGroup>

  <ItemGroup>
    <ProjectReference Include="..\SmbFileAuditMonitor.WebApp\SmbFileAuditMonitor.WebApp.csproj" />
  </ItemGroup>

</Project>
```
