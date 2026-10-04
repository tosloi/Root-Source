# Root session integration contract

The scanner integration is ready for a future website. No backend or live session delivery is included in this project yet.

## Website flow

1. Authenticate the creator. Create a session associated with that account, a random 8-character PIN, an opaque session ID and a cryptographically random upload token (at least 32 characters).
2. Store only the upload-token hash, expiry, creator ID and session state server-side. The PIN is a display identifier, not permission to read results.
3. Create a private JSON document with `version: 1`, `pin`, `session_id`, `api_origin` (HTTPS origin only), `upload_token`, and `expires_at` (Unix seconds).
4. Run `python tools/package_session.py --exe release/Root.exe --session PRIVATE_SESSION.json --output Root-session.exe`. Serve that personalized download. The executable contains only the upload credential, never the creator login or result-viewing credential. Package before code signing; adding a trailer after signing invalidates the signature.
5. The linked scanner automatically detects Minecraft, scans, saves its local HTML report and posts JSON results. Its UI shows the linked PIN, uploading status, server-confirmed success or retryable failure.
6. The website exposes results only to the authenticated creator. Polling or server events can notify that creator; do not use the PIN as authorization. Creator notification and account access controls belong to the future backend.

## Result upload

`POST /api/scanner/sessions/{session_id}/results`

Headers: `Content-Type: application/json`, `Authorization: Bearer {upload_token}`, `Idempotency-Key: {session_id}`.

Body: `schema_version` (1), `scanner` (Root), `duration_seconds`, `process` (pid, started_at), `counts` (detections, warnings, suspicious), `detections` array (message, timestamp, hits, severity). No raw process-memory contents, addresses or creator credentials are sent.

Validate token hash against this exact session, expiry, body shape and 8 MiB size limit. Atomically persist a result and mark the session complete before returning 200, 201 or 204. Repeating the same upload must return success without overwriting the original; different payloads for a completed session should return 409. Return 401/403 for bad credentials and 410 for expiry. Never return a redirect; the client disables redirects and uses normal HTTPS certificate validation.

Bind downloads to the creator's session, rate-limit session creation and submissions, expire unused sessions and implement retention/deletion before production deployment. Exclude personalized EXEs and private session JSON from public artifacts, logs and version control. An upload token can submit results, so possession of a downloadable EXE is not proof of scan authenticity.

## Local build

The ordinary release/Root.exe contains no session or endpoint and makes no result-upload requests. It displays LOCAL. Use a fresh personalized download for each session. The linked completion screen allows retrying failed uploads but does not start a second scan with the same upload credential.

## Verification

Release compilation and packager validation are checked locally. Live HTTPS upload, website ownership enforcement and creator delivery require the future backend and remain unverified.

Extended detection fields: `source_file`, `evidence`, `sha256`. These may include local mod/DLL paths or Windows event channel/record identifiers. PowerShell script bodies are never included. Treat paths as private session data. Fileless findings are system-wide review indicators and must not be displayed as confirmed Minecraft cheating.
