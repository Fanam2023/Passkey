# PasskeyHub Test Console

A single page for testing an app's passkeys with its **real login**, before the
app's own screens are wired up: sign in to the app → create a passkey → list /
remove → sign in with the passkey → exchange the result with the app backend.

```bash
python -m http.server 3101 --bind 127.0.0.1      # from this folder
# open http://localhost:3101  (localhost, not 127.0.0.1: passkeys are bound to the domain)
```

The app must be registered in PasskeyHub with `--origin http://localhost:3101`.
Presets: Fanam Admin (email + password), Fanam Pay (phone + PIN), or any app by
pasting an access token. Nothing is stored; the token stays in memory.

Automated run (Chrome virtual authenticator): `e2e/fanam-staging.e2e.mjs`.
