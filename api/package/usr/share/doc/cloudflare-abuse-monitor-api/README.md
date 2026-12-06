# Cloudflare Abuse Monitor API 0.3.0
Install with `apt install ./cloudflare-abuse-monitor-api_0.2.0_all.deb` (or dpkg -i followed by apt-get -f install). Requires monitor >=0.1.3. Tested against 0.1.3 source in development container. No systemd in container: installation skips service startup; use a systemd-enabled container for service testing.

Create key: `sudo cf-api-key create --name test --scope write` (save output securely). Read keys use --scope read. List: `sudo cf-api-key list`; revoke: `sudo cf-api-key revoke --name test`. Keys persist on removal; purge deletes keys. Original monitor files are never removed by this package.

Test: `read -rs KEY; curl -fsS -H "X-API-KEY: $KEY" http://127.0.0.1:8090/api/v1/health` (enter key at prompt). Avoid shared shell history and command-line exposure on multiuser systems. Use HTTPS for non-loopback clients.

All routes under /api/v1. GET health, scores (hours optional, min_score optional, fixed top 20), scores/{ip} (hours defaults 24), candidates, candidates/{ip}, reports (limit/offset), reports/{id}, reports/{id}/content, status, statistics, statistics/classifications, jobs/{id}, openapi.json. Write scope: POST evaluation/run (synchronous read-only reevaluation), POST reports/generate (202; all current candidates; poll jobs/{id}), POST reports/{id}/refresh, PATCH reports/{id}/status with JSON {"status":"Approved"} or Deferred/Dismissed/Submitted; optional reference only for Submitted. SMTP transmission occurs in the desktop app. Generation jobs are in-memory, lost on broker restart, maximum 100 retained; timeout 900s may leave already committed reports. Inspect reports before retry. Candidate evaluation does not apply reporting suppression until generation. Statistics count event rows except Requests, which counts distinct Ray IDs. Status reflects database history, not systemd liveness. Swagger UI disabled; authenticated OpenAPI JSON available.

Security: frontend unprivileged; broker runs as root with systemd sandbox and fixed operation allowlist; credentials path masked; socket restricted to API group. A compromised frontend can invoke all broker operations regardless of key scope. Do not add other users to API group. No external bind or nginx changes. No app-level rate limiter; concurrency limited; configure nginx rate and body limits before exposure. Do not expose raw HTTP port. API keys are hashed SHA-256 of high entropy random keys. No key logging. Review report contents as untrusted external data.

Nginx example (inside existing HTTPS server, after reviewing routing):
```
location /api/v1/ {
    client_max_body_size 16k;
    proxy_pass http://127.0.0.1:8090;
    proxy_set_header X-API-KEY $http_x_api_key;
    proxy_read_timeout 65s;
}
```
Use `nginx -t` before reload. Add rate limiting and appropriate LAN/mTLS restrictions separately. Do not log request headers. No public exposure by default.
# API 0.2.0
Requires core >= 0.1.3. Existing routes retained; candidate evaluation delegates to core, so IPsEvaluated now includes excluded sources and candidate details include explanation fields. New authenticated GET routes under /api/v1: health/detail, versions, evaluation/detail (optional ip), collections (limit/offset), configuration, exclusions. POST exclusions (cidr, reason, optional expires_at UTC Z) and DELETE exclusions?cidr=... require write scope. Only CIDR entries are writable; legacy exclusions and other settings are read-only. Atomic replacement of evaluation.json; avoid concurrent manual edits or core upgrades. No automatic report submission. No schema or nginx changes. Existing key store retained by package scripts. Broker remains privileged and can write configuration; compromised frontend can invoke broker operations. Detailed health and evaluation can be expensive; use on demand.
# API 0.3.0
Requires core >= 0.1.4. Existing /api/v1 routes and defaults retained. Scores and individual score accept window=24h,7d,30d,all (all history); hours and window are mutually exclusive. Candidates, individual candidate and POST evaluation/run accept 24h,7d,30d. Evaluation/detail also accepts all (three separate windows, not unlimited history). Behavioral metrics are supplied by core in explained results. Report generation remains governed by core configuration enable_long_term_candidates; no new configuration writes or per-request override. Existing exclusions remain writable. No schema or service architecture change. Individual score SQL retained because core has no individual scoring function. Existing top-20 and min_score behavior retained.


The write-scoped `POST /api/v1/reports/{id}/email-attempt` route records a desktop SMTP attempt. Use `reserve` with a unique 32-character lowercase hex `attempt` and the SHA-256 `body_sha256` of the reviewed report text encoded as UTF-8. Only approved reports with matching text and no other attempt can be reserved. Use the same attempt ID to `complete` after SMTP acceptance or `release` after a verified failure. The broker uses the existing Core reporter and database fields. Manual status changes conflict while an SMTP attempt is open. The API receives attempt metadata only.
