// LOCAL STAND-IN for the Fanam backend's two passkey exchange routes, for demos
// and tests before the real backend has them. It verifies PasskeyHub results for
// real (same code as passkey-exchange.js) but issues FAKE tokens: it has no
// access to the real user database or token signing.
//
//   PASSKEYHUB_ISSUER=http://localhost:8100 node standin-server.js     # port 4100

const express = require("express")
const crypto = require("node:crypto")
const { mountPasskeyExchange } = require("./passkey-exchange")

const app = express()
const PORT = Number(process.env.PORT || 4100)

app.use((req, res, next) => {
  res.set({ "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Content-Type, Authorization",
            "Access-Control-Allow-Methods": "POST, OPTIONS" })
  if (req.method === "OPTIONS") return res.sendStatus(204)
  next()
})

const fakeLogin = (label) => (user) => ({
  status_code: 200,
  status: "Success",
  message: `${label} login successful (STAND-IN: fake tokens)`,
  result: {
    access_token: `standin-access-${crypto.randomUUID()}`,
    refresh_token: `standin-refresh-${crypto.randomUUID()}`,
    signed_in_as: user.externalUserId,
    attributes: user.attributes,
  },
  is_encrypted: false,
})

mountPasskeyExchange(app, { path: "/api/auth/passkey/exchange", appKey: "fanam-pay", login: fakeLogin("Fanam Pay") })
mountPasskeyExchange(app, { path: "/api/auth/passkey/admin-exchange", appKey: "fanam-admin", login: fakeLogin("Admin") })

app.get("/health", (req, res) => res.json({ status: "ok", standin: true }))
app.listen(PORT, () => console.log(`Stand-in exchange on http://localhost:${PORT} (issuer ${process.env.PASSKEYHUB_ISSUER})`))
