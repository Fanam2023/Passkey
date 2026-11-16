# Deploy PasskeyHub on an Azure VM (Docker Compose)

This folder runs the PasskeyHub service on one Linux VM:

```
Browser / app backend ──HTTPS 443──► Caddy (certificate) ──► passkeyhub :8100 ──► PostgreSQL
                                     (profile https)          (always)            (profile local-db,
                                                                                    or Azure Database
                                                                                    for PostgreSQL)
```

| File | What it is |
|---|---|
| `docker-compose.yml` | The service, plus optional PostgreSQL and Caddy |
| `Caddyfile` | HTTPS reverse proxy; gets and renews the Let's Encrypt certificate itself |
| `.env.example` | Settings template. Copy it to `.env`. |
| `secrets/signing-key.pem` | You create this (step 4). Never commit it. |

Only the PasskeyHub **service** is deployed. The SDKs ship inside the apps:
`@fanam/passkeyhub` from npm, `passkeyhub` (pip) in the app backend.

## 1. Before you start

Get these from the client:

| Item | Example |
|---|---|
| VM access | Ubuntu 22.04/24.04, SSH user and key |
| Domain for PasskeyHub | `passkeyhub.rovian.com`, with access to add a DNS record |
| App domain (RP ID) and origin | `rovian.com`, `https://app.rovian.com`. **Final before users enrol**: changing it later invalidates every passkey. |
| Login API URL | `https://api.rovian.com`. PasskeyHub calls its `/temp/whoami`. |
| Database choice | PostgreSQL in a container on the VM, or Azure Database for PostgreSQL (recommended for production: managed backups) |

## 2. Prepare the VM

In the Azure portal, open the VM's **Networking → Network Security Group** and
allow inbound:

| Port | Source | Why |
|---|---|---|
| 22 | Your IP only | SSH |
| 80 | Any | Let's Encrypt check and HTTP→HTTPS redirect |
| 443 | Any | PasskeyHub |

Do not open 8100 or 5432: the service and database are reachable only on the VM.

SSH in and install Docker:

```bash
ssh <user>@<vm-public-ip>
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER      # then log out and back in
docker compose version             # should print v2.x
```

## 3. DNS

Add an **A record**: `passkeyhub.<domain>` → the VM's public IP. Check with
`nslookup passkeyhub.<domain>`. Caddy can only get the certificate once this resolves.

## 4. Code, settings and signing key

```bash
git clone https://github.com/Fanam2023/Passkey.git passkeyhub
cd passkeyhub/deploy
cp .env.example .env
nano .env
```

Fill in `.env`:

| Setting | Value |
|---|---|
| `COMPOSE_PROFILES` | `local-db,https` (database on the VM) or `https` (Azure Database for PostgreSQL) |
| `PASSKEYHUB_ISSUER` | `https://passkeyhub.<domain>` |
| `PASSKEYHUB_DOMAIN` | `passkeyhub.<domain>` |
| `POSTGRES_PASSWORD` | A long random value: `openssl rand -base64 24` (local-db only) |
| `PASSKEYHUB_DATABASE_URL` | local-db: `postgresql://passkeyhub:<same password>@postgres:5432/passkeyhub`. Azure: its connection string with `?sslmode=require`. |

Create the signing key (it signs every passkey sign-in result):

```bash
mkdir -p secrets
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out secrets/signing-key.pem
sudo chown 1000:1000 secrets/signing-key.pem   # the container's user
chmod 600 secrets/signing-key.pem
```

Keep a copy of the key in **Azure Key Vault** (or another safe store). If it is
lost, generate a new one: signed results are short-lived, so nothing breaks
beyond in-flight sign-ins.

## 5. Start

```bash
docker compose up -d --build
docker compose ps                  # passkeyhub "healthy", caddy and postgres "running"
docker compose logs -f caddy       # wait for "certificate obtained successfully"
```

## 6. Create tables and register the app

```bash
docker compose exec passkeyhub python -m passkeyhub_service.admin init-db

docker compose exec passkeyhub python -m passkeyhub_service.admin register-app \
  --app-key rovian --name Rovian \
  --rp-id rovian.com --rp-name Rovian \
  --origin https://app.rovian.com \
  --token-mode introspection --introspection-url https://api.rovian.com/temp/whoami \
  --user-id-template "{account_type}:{identifier}" --username-claim identifier

docker compose exec passkeyhub python -m passkeyhub_service.admin list-apps
```

If the Login API runs **on the same VM**, use
`--introspection-url http://host.docker.internal:8001/temp/whoami`.

## 7. Check

```bash
curl https://passkeyhub.<domain>/health                  # {"status":"ok","version":"1.0.0"}
curl https://passkeyhub.<domain>/.well-known/jwks.json   # one EC key
```

## 8. Point the apps at it (changing the service URL)

| Where | Setting | Then |
|---|---|---|
| Login API `.env` | `PASSKEYHUB_ISSUER=https://passkeyhub.<domain>` | Restart the API |
| Login API `.env` | `CORS_ORIGINS=https://app.<domain>` | Restart the API |
| Frontend `apps/user/.env` | `REACT_APP_PASSKEYHUB_URL = https://passkeyhub.<domain>` | **Rebuild and redeploy** the frontend: CRA bakes `.env` in at build time |
| Frontend `apps/user/.env` | `REACT_APP_BASE_URL` | The production Login API (the exchange endpoint lives there) |

Passkeys made against another domain (e.g. `localhost`) do not carry over.
Users create new ones on the production domain.

## 9. Day-to-day

| Task | Command |
|---|---|
| Update to a new version | `git pull && docker compose up -d --build` |
| Logs | `docker compose logs -f passkeyhub` |
| Restart | `docker compose restart passkeyhub` |
| Back up (local-db) | `docker compose exec -T postgres pg_dump -U passkeyhub passkeyhub > backup-$(date +%F).sql` |
| Clean up old challenges (daily cron) | `docker compose exec -T postgres psql -U passkeyhub -c "DELETE FROM pk_challenges WHERE expires_at < now() - interval '1 day';"` |
| Disable an app | `docker compose exec passkeyhub python -m passkeyhub_service.admin disable-app --app-key X` |

Containers restart by themselves after a VM reboot (`restart: unless-stopped`).

## 10. Troubleshooting

| Symptom | Check |
|---|---|
| Caddy can't get a certificate | DNS points at the VM; ports 80/443 open in the NSG; `docker compose logs caddy` |
| `passkeyhub` keeps restarting | `docker compose logs passkeyhub`. Usually the database URL or a missing `secrets/signing-key.pem`. |
| Sign-in result rejected by the Login API | Its `PASSKEYHUB_ISSUER` must equal this `.env`'s `PASSKEYHUB_ISSUER` exactly, and the API must reach `/.well-known/jwks.json` |
| "Not allowed" / CORS error in the browser | The page's origin must be in the app's `--origin` list (re-run `register-app`) |
| Registration says the token check is unavailable (502) | PasskeyHub can't reach the `--introspection-url` from the VM |

## Local rehearsal (Docker Desktop)

The same kit without a domain or HTTPS. Passkeys work on `localhost` over HTTP.

```bash
cd deploy
cp .env.example .env
# .env: COMPOSE_PROFILES=local-db, PASSKEYHUB_ISSUER=http://localhost:8200,
#       PASSKEYHUB_PORT=8200, and a matching password in both DB settings
docker compose build
mkdir -p secrets
docker run --rm passkeyhub-service:1.0.0 python -c "from cryptography.hazmat.primitives.asymmetric import ec; from cryptography.hazmat.primitives import serialization as s; print(ec.generate_private_key(ec.SECP256R1()).private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode(), end='')" > secrets/signing-key.pem
docker compose up -d
docker compose exec passkeyhub python -m passkeyhub_service.admin init-db
docker compose exec passkeyhub python -m passkeyhub_service.admin register-app --app-key rovian --name Rovian \
  --rp-id localhost --rp-name Rovian --origin http://localhost:3000 \
  --token-mode introspection --introspection-url http://host.docker.internal:8001/temp/whoami \
  --user-id-template "{account_type}:{identifier}" --username-claim identifier
```

Run the key command from Git Bash, not Windows PowerShell 5.1: its `>` writes
UTF-16, which isn't a valid PEM file. Then set the apps' service URL to
`http://localhost:8200` (step 8).
