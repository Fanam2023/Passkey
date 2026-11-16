# PasskeyHub

Passkey (WebAuthn) sign-in as a plug-in for existing applications. One
PasskeyHub service serves many apps; each app adds a small amount of code and
keeps its own login, sessions and users.

```
 Your app (any stack)                              PasskeyHub service
 ┌────────────────────────────┐   register /       ┌─────────────────────────────┐
 │ Frontend                   │   sign in          │ WebAuthn ceremonies          │
 │  @fanam/passkeyhub ────────┼───────────────────►│ passkey database (all apps)  │
 │  (button, prompt, manage)  │◄── signed result ──┤ per-app domain + origins     │
 │            │               │                    │ recognises your users via    │
 │            ▼ exchange      │                    │ your own access token        │
 │ Backend                    │                    └─────────────────────────────┘
 │  passkeyhub (pip) verifies the result → your normal login response
 └────────────────────────────┘
```

| Part | Folder | Package |
|---|---|---|
| Service | [`service/`](service/) | `passkeyhub-service` (Docker image) |
| Frontend SDK (React 18+) | [`sdk/react/`](sdk/react/) | `@fanam/passkeyhub` |
| Backend SDK (Python) | [`sdk/python/`](sdk/python/) | `passkeyhub` |
| Browser test (Rovian) | [`e2e/`](e2e/) | - |

**Docs**
- [docs/INTEGRATION.md](docs/INTEGRATION.md) — add passkeys to an app, step by step
- [docs/PRODUCTION.md](docs/PRODUCTION.md) — production configuration and checklist

## How it works

1. **Add a passkey.** The signed-in user clicks "Create a passkey". The frontend
   SDK calls PasskeyHub with the app's *own* access token. PasskeyHub checks
   that token, using the app's configured method, and builds the user's ID from
   its claims. The app never sends user IDs.
2. **Sign in.** The user clicks "Sign in with a passkey" and gives no username.
   PasskeyHub verifies the passkey and returns a **signed, 60-second result**
   naming the user.
3. **Exchange.** The frontend posts that result to the app's backend. The
   backend SDK verifies it and the app runs its **own** login. The user gets the
   same session and tokens as with a password login.

## Run locally

Prerequisite: PostgreSQL. The local setup uses the Docker container `rovian-postgres` on port 5433.

```powershell
cd service
copy .env.example .env                      # set PASSKEYHUB_DATABASE_URL
python -m venv ..\.venv; ..\.venv\Scripts\activate
pip install -e ".[test]"
python -m passkeyhub_service.admin init-db
uvicorn passkeyhub_service.api:app --port 8100
```

Swagger: http://localhost:8100/docs · Public keys: http://localhost:8100/.well-known/jwks.json

## Tests

```powershell
cd service;    python -m pytest tests -q     # 21 API tests (software authenticator, real DB)
cd sdk/python; python -m pytest tests -q     # 9 verifier tests
cd e2e;        npm install; npm run test:rovian   # real Chrome against the Rovian frontend
```
