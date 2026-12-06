# Cloudflare Abuse Monitor Desktop

A Windows desktop application for monitoring security events, investigating suspicious activity, evaluating threat scores and managing abuse reports through the Cloudflare Abuse Monitor REST API.

## Current Release

| Component | Version |
| --- | --- |
| Desktop | 0.6.0 |
| REST API | 0.3.0 |
| Core | 0.1.4 |

## System Requirements

- Windows 11 (64-bit).
- Network connectivity to a configured Cloudflare Abuse Monitor REST API.
- A valid API key.
- A valid client certificate when required by the endpoint.

The published executable is self-contained and includes the .NET 10 runtime. No separate runtime installation is required. The .NET 10 SDK is required only for building from source.

## Installation

1. Download the Windows x64 distribution from the GitHub Releases page.
2. Optionally verify the SHA-256 checksum of the archive.
3. Extract the archive to a directory of your choice.
4. Launch `CloudflareAbuseDesktop.exe`.
5. Open **Settings & Diagnostics** to configure the API connection.

No installer is required. Existing settings are retained when upgrading. Extract releases into separate directories to preserve earlier versions.

## API Configuration

Enter the API base URL and API key in **Settings & Diagnostics**. Select a client certificate if required, choose **Test connection**, then **Save settings**.

| Key type | Permissions |
| --- | --- |
| Read | Read-only monitoring and investigation |
| Write | Read and write operations |

Write operations require confirmation. HTTPS is recommended for all API connections.

## Client Certificate Authentication (mTLS)

Desktop v0.6.0 adds optional client certificate authentication for HTTPS endpoints protected by mutual TLS. This supplements, rather than replaces, API key authentication.

1. Import the client certificate and its private key (PFX or P12) into the Windows certificate store under **Current User > Personal**.
2. Open **Settings & Diagnostics** and enter the HTTPS API URL and API key.
3. Choose **Select client certificate** and select the appropriate certificate.
4. Choose **Test connection**, then **Save settings**.
5. Use **Clear client certificate** to remove the selection.

The application presents the selected certificate only to the HTTPS host and port configured when it was selected. After renewing the certificate or changing the API host or port, select the certificate again. The API key remains required.

## Application Overview

### Dashboard

Displays system health, component versions and collection activity.

### Threat Scores

Supports 24-hour, 7-day, 30-day, all-history and custom observation windows (1 to 8760 hours). Minimum score filtering applies to the list only. Individual IPv4 and IPv6 investigations use the selected observation window.

### Evaluation

Displays detailed evaluation results, behavioral metrics, threshold comparisons and reporting eligibility. All evaluation windows means three independent windows (24 hours, 7 days and 30 days), not unlimited history. Manual evaluation is for analysis only and does not change the configured reporting policy.

### Report Candidates

Displays candidate IP addresses identified by the server. The server remains authoritative for candidate eligibility.

### Abuse Reports

Supports report generation, review, status management, abuse contact discovery and report text copying. Report generation follows the configured server policy, not the most recent manual evaluation. Use the **Generation** menu to review the live policy, generate reports, or check the latest job. Generation requires confirmation and is prevented if policy retrieval fails. The **Selected report** controls handle details, text and status. The **Email submission** group shows the resolved recipient and available email actions. Reports are not automatically sent or submitted.

### Sending an approved abuse report

1. Open **Settings & Diagnostics → SMTP settings**. Enter a submission host, port, login name, password, and sender address. For Postfix, a typical setup is `mail.example.net` on port `587`, with a login name such as `jim` and a sender such as `security@example.net`. Postfix must permit the authenticated account to use that envelope sender. STARTTLS and a trusted server certificate are required.
2. Select a report under **Abuse Reports**, set its status to **Approved**, and confirm **Update status** with a write-scoped API key.
3. Choose **Load details** to resolve the recipient, then open **Draft email**. Review the sender, resolved recipient, subject and report text. If CFAM finds several addresses, select one. Cancel to leave the report approved.
4. Choose **Approve and send**. When the SMTP server accepts the message, CFAM records the submission and displays **Submitted**.

If CFAM cannot determine whether a send was accepted, the report keeps its open SMTP attempt and blocks another send. Once the original send has finished, load the report details and open **Resolve email attempt**, look up the displayed Message-ID prefix in the SMTP server logs, and record whether the server accepted it. A confirmed rejection leaves the report **Approved** for another attempt. Providers without a resolved email still use the existing manual submission flow.

The updated desktop, API broker and Core reporter must be deployed together to enable this feature. The existing SQLite schema supports the email attempt and submission timestamps.

### Settings & Diagnostics

The **API connection** group contains the API URL, API key, client certificate and inline connection test. **SMTP** shows the configured server and sender and opens the SMTP editor. **Display** controls local-time formatting. Select **Show diagnostics** for live Core configuration, component versions, OpenAPI and JSON controls. Collection history and CIDR exclusion management remain available on their respective tabs.

## Application Settings

Settings are stored in:

`%LOCALAPPDATA%\CloudflareAbuseMonitor\settings.json`

The API key and SMTP password are encrypted using Windows DPAPI with CurrentUser scope. Settings are saved on normal exit. Failed settings loads disable automatic overwrite until settings are explicitly saved. Window size and maximized state are retained.

## Building from Source

Requires Windows x64 and the .NET 10 SDK. From the desktop source directory:

```powershell
dotnet restore
dotnet build -c Release
dotnet run
```

## Publishing

Create a self-contained Windows x64 executable:

```powershell
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true
```

Use the publish output directory reported by the .NET CLI. The executable includes the required .NET runtime and native runtime libraries.

## Troubleshooting

### Connection Failure

- Verify the API URL, network connectivity and API service availability.
- Verify the API key and its permissions.
- Confirm that the server HTTPS certificate is trusted.

### Client Certificate Failure

- Verify that the certificate is installed in Current User > Personal.
- Confirm that the associated private key is available.
- Check the certificate expiration date and endpoint trust configuration.
- Reselect the certificate after changing the API host or port.

### Write Operation Rejected

Confirm that the configured API key has write permissions.

## Security Considerations

- Use HTTPS and enable mutual TLS where appropriate.
- Use read-only API keys when write access is unnecessary.
- Protect client certificates and associated private keys.
- Never commit API keys, client certificates, private keys or other credentials to the repository.
- Keep application and server components updated.
- Review abuse reports before external submission.

## Release History

See [CHANGELOG.md](CHANGELOG.md) for release history.

## Project Repository

https://github.com/IzeHouze/Cloudflare-Abuse-Monitor
