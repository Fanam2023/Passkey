# Passkey exchange for an Express backend (Fanam Pay / Fanam Admin)

For the backend developer. After a passkey sign-in, the browser receives a signed
PasskeyHub result (valid 60 seconds, usable once). This route checks it and
returns the backend's **normal login response**, the same as the password login.

| File | What it is |
|---|---|
| `passkey-exchange.js` | **Copy into the backend.** `mountPasskeyExchange(app, { path, appKey, login })` |
| `standin-server.js` | Local stand-in with fake tokens, for demos before the real backend has the route |
| `test/exchange.test.mjs` | Tests: valid result, reuse, another app's result, a bare `user_id`, unknown account |

## Add it to the backend

```bash
npm install @fanam/passkeyhub-node      # private @fanam scope: npm read access needed
```

```js
const { mountPasskeyExchange } = require("./passkey-exchange")

// Fanam Pay users: return exactly what POST /api/auth/login returns
mountPasskeyExchange(app, {
  path: "/api/auth/passkey/exchange",
  appKey: "fanam-pay",
  login: (user) => authService.loginByUserId(user.attributes.user_id),
})

// SSO admins: return exactly what POST /api/auth/sso-admin-login returns
mountPasskeyExchange(app, {
  path: "/api/auth/passkey/admin-exchange",
  appKey: "fanam-admin",
  login: (user) => adminAuthService.loginByAdminId(user.attributes.admin_id),
})
```

`authService.loginByUserId` / `adminAuthService.loginByAdminId` stand for the
backend's existing code that creates the tokens after a successful password check.
Return `null` for a missing or blocked account.

| Setting | Value |
|---|---|
| `PASSKEYHUB_ISSUER` | PasskeyHub's public URL, exactly as PasskeyHub's own `PASSKEYHUB_ISSUER` |
| Route access | **Public** (no Bearer token): add both paths to the auth middleware's exceptions |

## Also required

- **Retire `/api/auth/passkey-user-guide-login`.** The current frontend calls it
  with only `{ user_id }` and receives tokens; that would let anyone who knows a
  user ID sign in as that user. The exchange route replaces it.
- The old passkey service at `/passkey/api` can be switched off once users have
  moved to PasskeyHub passkeys.

## Run the tests / stand-in

```bash
npm install
npm test
PASSKEYHUB_ISSUER=http://localhost:8100 npm run standin    # http://localhost:4100
```
