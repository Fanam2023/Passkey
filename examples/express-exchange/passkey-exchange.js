// Passkey sign-in for an Express backend (Fanam Pay / Fanam Admin), using PasskeyHub.
//
// Copy this file into the backend and mount it next to the existing auth routes:
//
//   const { mountPasskeyExchange } = require("./passkey-exchange")
//   mountPasskeyExchange(app, {
//     path: "/api/auth/passkey/exchange",        // Fanam Pay users
//     appKey: "fanam-pay",
//     login: (user) => authService.loginByUserId(user.attributes.user_id),   // same body as /auth/login
//   })
//   mountPasskeyExchange(app, {
//     path: "/api/auth/passkey/admin-exchange",  // SSO admins
//     appKey: "fanam-admin",
//     login: (user) => adminAuthService.loginByAdminId(user.attributes.admin_id), // same body as sso-admin-login
//   })
//
// The route must be PUBLIC (no Bearer token): the person isn't signed in yet.
// Settings: PASSKEYHUB_ISSUER = PasskeyHub's public URL, exactly as configured there.
//
// `login(user)` must return exactly what the password login returns, e.g.
//   { status_code: 200, status: "Success", message: "...", result: { access_token, refresh_token }, is_encrypted: false }
// so the frontend handles both logins the same way. Return null when the account
// no longer exists or is blocked; the route then answers 401 unknown_account.

const express = require("express")
const { PasskeyHubVerifier, passkeyExchangeHandler } = require("@fanam/passkeyhub-node")

function mountPasskeyExchange(app, { path, appKey, login, issuer = process.env.PASSKEYHUB_ISSUER, verifier } = {}) {
  if (!path || typeof login !== "function") throw new Error("path and login are required")
  if (!verifier && (!issuer || !appKey)) throw new Error("PASSKEYHUB_ISSUER and appKey are required")

  const passkeys = verifier || new PasskeyHubVerifier({ issuer, appKey })

  app.post(path, express.json(), passkeyExchangeHandler({
    verifier: passkeys,
    status: 200,
    login: async (user, req, res) => {
      const response = await login(user, req)
      if (!response) {
        res.status(401).json({ detail: { code: "unknown_account", message: "This account can't sign in" } })
        return undefined
      }
      return response
    },
  }))
  return passkeys
}

module.exports = { mountPasskeyExchange }
