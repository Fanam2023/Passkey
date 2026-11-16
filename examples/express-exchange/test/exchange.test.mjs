import assert from "node:assert/strict"
import { test, before, after } from "node:test"
import { createRequire } from "node:module"
import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair } from "jose"

const require = createRequire(import.meta.url)
const express = require("express")
const { PasskeyHubVerifier, RESULT_TYPE } = require("@fanam/passkeyhub-node")
const { mountPasskeyExchange } = require("../passkey-exchange.js")

const ISSUER = "https://passkeyhub.test"
const { privateKey, publicKey } = await generateKeyPair("ES256")
const jwks = createLocalJWKSet({ keys: [{ ...(await exportJWK(publicKey)), kid: "k1", alg: "ES256" }] })

let server, base
const logins = []

before(async () => {
  const app = express()
  mountPasskeyExchange(app, {
    path: "/api/auth/passkey/exchange",
    verifier: new PasskeyHubVerifier({ issuer: ISSUER, appKey: "fanam-pay", jwks }),
    login: async (user) => {
      logins.push(user)
      if (user.attributes.user_id === "blocked") return null
      return { status_code: 200, status: "Success", result: { access_token: "a-" + user.attributes.user_id, refresh_token: "r" } }
    },
  })
  await new Promise((r) => { server = app.listen(0, r) })
  base = `http://127.0.0.1:${server.address().port}/api/auth/passkey/exchange`
})
after(() => server.close())

async function result(userId, aud = "fanam-pay") {
  const now = Math.floor(Date.now() / 1000)
  return new SignJWT({ attrs: { user_id: userId }, amr: ["passkey"], jti: crypto.randomUUID() })
    .setProtectedHeader({ alg: "ES256", typ: RESULT_TYPE, kid: "k1" })
    .setIssuer(ISSUER).setAudience(aud).setSubject(`user:${userId}`)
    .setIssuedAt(now).setExpirationTime(now + 60)
    .sign(privateKey)
}

const post = (body) => fetch(base, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })

test("valid result returns the app's normal login response", async () => {
  const res = await post({ passkey_result: await result("u-42") })
  assert.equal(res.status, 200)
  const body = await res.json()
  assert.equal(body.result.access_token, "a-u-42")
  assert.equal(logins.at(-1).externalUserId, "user:u-42")
})

test("a result is accepted once", async () => {
  const r = await result("u-7")
  assert.equal((await post({ passkey_result: r })).status, 200)
  const again = await post({ passkey_result: r })
  assert.equal(again.status, 401)
  assert.equal((await again.json()).detail.code, "result_already_used")
})

test("rejects a missing result, another app's result, and a bare user_id", async () => {
  for (const [body, code] of [
    [{}, "missing_result"],
    [{ passkey_result: await result("u-1", "fanam-admin") }, "wrong_application"],
    [{ user_id: "u-1" }, "missing_result"],
  ]) {
    const res = await post(body)
    assert.equal(res.status, 401)
    assert.equal((await res.json()).detail.code, code)
  }
})

test("unknown or blocked account is 401 unknown_account", async () => {
  const res = await post({ passkey_result: await result("blocked") })
  assert.equal(res.status, 401)
  assert.equal((await res.json()).detail.code, "unknown_account")
})
