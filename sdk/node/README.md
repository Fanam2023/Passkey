# @fanam/passkeyhub-node

PasskeyHub backend SDK for Node.js (Express, NestJS, Fastify). It verifies the
signed result PasskeyHub returns after a passkey sign-in, so your backend can
issue its normal login response. Same rules as the Python SDK: ES256 only,
type `passkeyhub-result+jwt`, issuer, audience (your app key), expiry, and each
result accepted once.

```bash
npm install @fanam/passkeyhub-node      # private @fanam scope: needs npm read access
```

## Express

```js
const express = require("express");
const { PasskeyHubVerifier, passkeyExchangeHandler } = require("@fanam/passkeyhub-node");

const verifier = new PasskeyHubVerifier({
  issuer: process.env.PASSKEYHUB_ISSUER,   // e.g. https://passkeyhub.example.com
  appKey: process.env.PASSKEYHUB_APP_KEY,  // your app's key in PasskeyHub
});

// Public endpoint (no Bearer token): the user isn't signed in yet.
app.post("/api/auth/passkey/exchange", express.json(), passkeyExchangeHandler({
  verifier,
  // user.externalUserId is built by your app's user_id_template, e.g. "client:CL123"
  login: async (user) => issueClientLoginResponse(user.attributes.client_id),
}));
```

The handler replies `201` with whatever `login` returns, or
`401 { detail: { code, message } }`, which the React SDK understands.

## Any framework (NestJS, Fastify, ...)

```ts
import { PasskeyHubVerifier, PasskeyResultError } from "@fanam/passkeyhub-node";

try {
  const user = await verifier.verify(body.passkey_result);
  return this.auth.loginAs(user.externalUserId);
} catch (e) {
  if (e instanceof PasskeyResultError) throw new UnauthorizedException({ code: e.code, message: e.message });
  throw e;
}
```

## Several backend instances

Each result must be used once across all instances. Pass a shared replay cache:

```js
const verifier = new PasskeyHubVerifier({
  issuer, appKey,
  replayCache: {
    markUsed: async (jti, expiresAt) =>
      (await redis.set(`pkh:${jti}`, "1", { EXAT: Math.ceil(expiresAt), NX: true })) === "OK",
  },
});
```

## Errors

| `code` | Meaning |
|---|---|
| `missing_result` | No result in the request |
| `invalid_result` | Malformed, wrong type, wrong issuer or bad signature |
| `keys_unavailable` | PasskeyHub's public keys could not be loaded |
| `expired_result` | Older than 60 seconds; sign in again |
| `wrong_application` | Issued for another app key |
| `result_already_used` | Replayed result |

Requires Node.js 18+. Tests: `npm test`.
