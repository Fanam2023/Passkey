# PasskeyHub in production

What changes between the local setup and production, in the order you'd do
it. Local values are shown for comparison.

## 1. Pick the domains first

Passkeys are bound to a domain, the **RP ID**. Choose it before real users
enrol: changing it later makes every existing passkey unusable.

| | Local | Production (example) |
|---|---|---|
| App (RP ID) | `localhost` | `rovian.com` (also covers `app.rovian.com`) |
| App origin | `http://localhost:3000` | `https://app.rovian.com` |
| PasskeyHub | `http://localhost:8100` | `https://passkeyhub.rovian.com` |
| Login API | `http://127.0.0.1:8001` | `https://api.rovian.com` |

- HTTPS is required everywhere except `localhost`.
- Apps on **subdomains of one domain** can share passkeys by using the parent
  domain as the RP ID.
- Apps on **unrelated domains** get their own RP ID. One app can accept several
  of its domains through WebAuthn Related Origin Requests
  (`https://<rp-id>/.well-known/webauthn`). That isn't built yet.

## 2. Deploy the PasskeyHub service

On a single VM, use the Docker Compose kit in `deploy/`: step-by-step in
[deploy/DEPLOY_AZURE_VM.md](../deploy/DEPLOY_AZURE_VM.md).

| Item | Production setting |
|---|---|
| Image | `service/Dockerfile`. Runs `uvicorn passkeyhub_service.api:app` on port 8100 as a non-root user. |
| Hosting | e.g. Azure Container Apps or App Service for Containers, behind HTTPS |
| Database | PostgreSQL 13+ (e.g. Azure Database for PostgreSQL Flexible Server). Create the tables with `python -m passkeyhub_service.admin init-db`. |
| `PASSKEYHUB_DATABASE_URL` | From Key Vault |
| `PASSKEYHUB_ENV` | `production`. The service then refuses to start without a provided signing key. |
| `PASSKEYHUB_ISSUER` | `https://passkeyhub.rovian.com`, exactly as app backends reach it |
| `PASSKEYHUB_SIGNING_KEY_FILE` | EC P-256 private key (PEM) mounted from Key Vault. Generate it once: `openssl ecparam -name prime256v1 -genkey -noout \| openssl pkcs8 -topk8 -nocrypt -out signing-key.pem` |
| Scaling | Stateless. Challenges live in the database, so any number of instances works. |
| Health check | `GET /health` |
| Public keys | `GET /.well-known/jwks.json`. Cacheable; app backends cache it for 5 minutes. |

Add these in front of the service:
- **Rate limiting** on `/v1/apps/*/authentication/options` and `/registration/options` (e.g. Azure Front Door / API Management, or nginx `limit_req`).
- **Firewall:** only the HTTPS port is public. The database is reachable only from the service.

## 3. Register each app with production values

```bash
python -m passkeyhub_service.admin register-app --app-key rovian --name Rovian \
  --rp-id rovian.com --rp-name "Rovian" \
  --origin https://app.rovian.com \
  --origin android:apk-key-hash:<base64url SHA-256 of the app signing cert> \
  --token-mode introspection --introspection-url https://api.rovian.com/temp/whoami \
  --user-id-template "{account_type}:{identifier}" --username-claim identifier
```

| Choice | Notes |
|---|---|
| `--token-mode introspection` | PasskeyHub calls the app's token-check URL. Nothing is shared, but it needs network access to the API. |
| `--token-mode jwks` | Best for apps that sign tokens with RS256/ES256: give `--jwks-url`, and optionally `--token-issuer` and `--token-audience`. |
| `--token-mode hs256` | Only if the app uses a shared-secret JWT and introspection isn't possible. PasskeyHub then holds that secret. |
| `--user-id-template` | Must stay the same once users enrol. It is how passkeys find their user. |

## 4. App backend

| Setting | Value |
|---|---|
| `pip install passkeyhub` | the backend SDK |
| `PASSKEYHUB_ISSUER` | `https://passkeyhub.rovian.com` |
| `PASSKEYHUB_APP_KEY` | `rovian` |
| `CORS_ORIGINS` | `https://app.rovian.com` (instead of `*`) |
| Exchange path public | `/temp/passkey/exchange` in **the main platform's** `PUBLIC_PATHS` too |
| Several API instances | Pass a shared replay cache (Redis) to `PasskeyHubVerifier`; see `sdk/python/README.md` |

## 5. App frontend

| Setting | Value |
|---|---|
| `npm install @fanam/passkeyhub` | needs read access to the private `@fanam` npm scope (`.npmrc` with `NPM_TOKEN`) |
| `REACT_APP_PASSKEYHUB_URL` | `https://passkeyhub.rovian.com` |
| `REACT_APP_PASSKEYHUB_APP_KEY` | `rovian` |
| `REACT_APP_BASE_URL` | `https://api.rovian.com` (the exchange endpoint lives there) |

## 6. Android app

1. On the RP domain, serve `https://rovian.com/.well-known/assetlinks.json`
   granting `delegate_permission/common.get_login_creds` to the app's package
   and signing-certificate fingerprint.
2. Add the app's `android:apk-key-hash:...` origin with `register-app --origin` (step 3).
3. The app calls PasskeyHub's same `/v1/apps/rovian/...` endpoints through Android Credential Manager.

## 7. Operations

| Task | How |
|---|---|
| Clean up old challenges (daily) | `DELETE FROM pk_challenges WHERE expires_at < now() - interval '1 day';` |
| Audit log | `pk_audit_events`. Decide a retention period, e.g. `DELETE ... WHERE created_at < now() - interval '180 days'`. |
| Backups | The passkey database holds only public keys, but losing it means users must re-enrol. Back it up like any user data. |
| Disable an app | `python -m passkeyhub_service.admin disable-app --app-key X`. Its passkeys are kept. |
| Signing key | Keep it in Key Vault. Rotation (publishing two keys during a changeover) is planned. |

## 8. Go-live checklist

- [ ] RP ID and domains final; HTTPS on PasskeyHub, the API and the app
- [ ] `PASSKEYHUB_ENV=production` with a provided signing key; `PASSKEYHUB_ISSUER` matches the public URL
- [ ] App registered with production `--rp-id`, `--origin` values and token mode
- [ ] Exchange endpoint public on the **main** platform, with CORS limited to the app's origin
- [ ] Rate limiting in front of PasskeyHub
- [ ] Challenge-cleanup job and audit retention scheduled
- [ ] Tested on Windows Hello, macOS/iOS, Android and a security key
