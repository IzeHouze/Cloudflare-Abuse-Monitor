# Changelog

## 0.6.0
- Select a Windows Personal store client certificate for HTTPS API connections that require mutual TLS.
- The app saves the certificate thumbprint and HTTPS origin. The private key stays in Windows.

## 0.5.0
- API 0.3.0 / Core 0.1.4 integration, explicit scoring windows and multi-window evaluation.
- Behavioral metrics, thresholds, report eligibility, paging and job status.
- Live reporting policy preview and confirmation before report generation.
- Manual evaluation and reporting policy clearly distinguished; operation status includes requested window.
- Existing settings, DPAPI, Sentinel icon and manual reporting workflow retained.
- Development baseline passed 11 user acceptance tests. Final presentation changes require Windows smoke testing. No server changes.
