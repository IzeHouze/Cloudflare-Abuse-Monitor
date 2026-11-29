# Cloudflare Abuse Monitor Desktop v0.4.2
Windows / .NET 10 SDK. Open this folder in VS Code; run `dotnet restore`, `dotnet build`, `dotnet run` or F5. Extract to a separate directory to preserve earlier versions.
Existing settings at %LOCALAPPDATA%\CloudflareAbuseMonitor\settings.json are reused, including the DPAPI CurrentUser encrypted API key. Settings are saved on normal exit; failed loads disable automatic overwrite until explicitly saved. Window size and maximized state are saved too.
Six tabs retain independent grids and JSON responses. Click a row to populate its identifier; right-click to copy a cell. JSON is collapsed by default. Use Settings & Diagnostics to test connectivity. Writes require confirmation. API routes and payload conventions are unchanged from v0.1. No automatic report delivery. Dashboard currently shows tables rather than charts; filtering and automatic job polling are not implemented. Build and live API tests have not been performed in the generation environment.

## v0.3
Abuse Reports includes a read-only recipient field, Copy email and Find recipient. Recipient discovery uses recognized contact fields in report detail JSON; no email is sent. The deployed response schema has not been verified. No external NuGet dependencies.

## v0.3.1
Recipient lookup prioritizes Recipient, EvidenceJSON.Provider.AbuseEmail, EvidenceJSON.Registry.AbuseContacts[].Emails, then abuse-role RDAP vCard emails. Serialized JSON fields are decoded individually. Contact source, verification status and reporting method are displayed; no automatic email or change to backend policy. Build not tested: .NET SDK unavailable in generation environment.

## v0.3.2
Tabs follow operational order: Dashboard, Threat Scores, Evaluation, Report Candidates, Abuse Reports, Settings & Diagnostics. POST JSON is labeled Advanced Parameters. Right-click a threat-score row and choose View candidate to open the existing candidate detail endpoint for its IP; an IP that is not a candidate may return an API error. No new endpoints, report filtering, or backend changes. Build and live API tests remain unverified.

## v0.4.0

Requires API 0.2.0 and core 0.1.3 for new features. Existing routes remain unchanged.
- Dashboard: detailed health and versions.
- IP Investigation: score, candidate and detailed evaluation lookup; context navigation from IP-bearing grids.
- Evaluation: all-IP and individual-IP explanations. The server remains authoritative.
- Collections: limit/offset and coverage diagnostics.
- Exclusions: list, add CIDR with reason and optional UTC expiry, remove CIDR; mutations require confirmation and a write-scoped key. Legacy exclusions are read-only.
- Settings: core configuration and versions.
- Nested diagnostics are displayed as formatted JSON alongside the existing grid; no assumed response schema.

Build on Windows with `dotnet build` and `dotnet run`. Existing DPAPI settings and Sentinel icon are preserved. No server installation changes are included. Persistent reconnaissance, raw event investigation and new manual report generation are not implemented in this release. Compilation and live API testing must be performed on Windows.

## v0.4.2
Desktop-only presentation update: report text viewer and copying, explicit report status selection tied to loaded report, collection paging controls, friendly grid headings and bounded widths, optional local timestamp display (session only), exclusion labels and Never display, per-tab status messages, and threshold field summaries for individual evaluation responses. Raw JSON remains available. Coverage summary remains in raw JSON; no inferred coverage metrics or new API routes. Build and live tests are required on Windows.

## v0.4.2 corrective release
Restores button insertion into the shared toolbar in MainWindow.Add(). All other v0.4.1 functionality retained. Windows compilation and runtime testing pending.
