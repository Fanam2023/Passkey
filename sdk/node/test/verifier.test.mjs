import assert from "node:assert/strict";
import { test } from "node:test";
import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair } from "jose";
import {
  InMemoryReplayCache,
  PasskeyHubVerifier,
  PasskeyResultError,
  RESULT_TYPE,
  passkeyExchangeHandler,
} from "../src/index.mjs";

const ISSUER = "https://passkeyhub.test";
const APP = "my-app";

const { privateKey, publicKey } = await generateKeyPair("ES256");
const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "ES256", use: "sig" };
const jwks = createLocalJWKSet({ keys: [jwk] });

async function result({ claims = {}, header = {}, key = privateKey, expSeconds = 60 } = {}) {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ attrs: { client_id: "CL1" }, cid: "cred-1", amr: ["passkey"], jti: crypto.randomUUID(), ...claims })
    .setProtectedHeader({ alg: "ES256", typ: RESULT_TYPE, kid: "k1", ...header })
    .setIssuer(claims.iss ?? ISSUER)
    .setAudience(claims.aud ?? APP)
    .setSubject("client:CL1")
    .setIssuedAt(now)
    .setExpirationTime(now + expSeconds)
    .sign(key);
}

const verifier = () => new PasskeyHubVerifier({ issuer: ISSUER + "/", appKey: APP, jwks });

async function rejects(promise, code) {
  await assert.rejects(promise, (e) => e instanceof PasskeyResultError && e.code === code);
}

test("valid result returns the app's user", async () => {
  const user = await verifier().verify(await result());
  assert.equal(user.externalUserId, "client:CL1");
  assert.deepEqual(user.attributes, { client_id: "CL1" });
  assert.equal(user.credentialId, "cred-1");
  assert.deepEqual(user.claims.amr, ["passkey"]);
});

test("missing or malformed result", async () => {
  await rejects(verifier().verify(undefined), "missing_result");
  await rejects(verifier().verify(""), "missing_result");
  await rejects(verifier().verify("not-a-jwt"), "invalid_result");
});

test("wrong type or algorithm is not a PasskeyHub result", async () => {
  await rejects(verifier().verify(await result({ header: { typ: "JWT" } })), "invalid_result");
  const hs = await new SignJWT({ sub: "x" })
    .setProtectedHeader({ alg: "HS256", typ: RESULT_TYPE })
    .sign(new TextEncoder().encode("x".repeat(32)));
  await rejects(verifier().verify(hs), "invalid_result");
});

test("signature from another key is rejected", async () => {
  const other = await generateKeyPair("ES256");
  await rejects(verifier().verify(await result({ key: other.privateKey })), "invalid_result");
});

test("expired result", async () => {
  await rejects(verifier().verify(await result({ expSeconds: -30 })), "expired_result");
});

test("result for another application or issuer", async () => {
  await rejects(verifier().verify(await result({ claims: { aud: "other-app" } })), "wrong_application");
  await rejects(verifier().verify(await result({ claims: { iss: "https://evil.test" } })), "invalid_result");
});

test("each result logs in once", async () => {
  const v = verifier();
  const r = await result();
  await v.verify(r);
  await rejects(v.verify(r), "result_already_used");
});

test("keys that cannot be loaded", async () => {
  const v = new PasskeyHubVerifier({
    issuer: ISSUER, appKey: APP,
    jwks: async () => { throw new TypeError("fetch failed"); },
  });
  await rejects(v.verify(await result()), "keys_unavailable");
});

test("replay cache forgets expired entries", () => {
  const cache = new InMemoryReplayCache();
  const past = Date.now() / 1000 - 1;
  assert.equal(cache.markUsed("a", past), true);
  assert.equal(cache.markUsed("a", past + 100), true); // expired entry dropped first
  assert.equal(cache.markUsed("a", past + 100), false);
});

function fakeRes() {
  return {
    statusCode: 0, body: undefined, headersSent: false,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; this.headersSent = true; return this; },
  };
}

test("Express handler: 201 with the app's login response", async () => {
  const handler = passkeyExchangeHandler({
    verifier: verifier(),
    login: async (user) => ({ status_code: 200, result: { access_token: "t-" + user.attributes.client_id } }),
  });
  const res = fakeRes();
  await handler({ body: { passkey_result: await result() } }, res, assert.fail);
  assert.equal(res.statusCode, 201);
  assert.equal(res.body.result.access_token, "t-CL1");
});

test("Express handler: 401 with a stable code", async () => {
  const handler = passkeyExchangeHandler({ verifier: verifier(), login: assert.fail });
  const res = fakeRes();
  await handler({ body: {} }, res, assert.fail);
  assert.equal(res.statusCode, 401);
  assert.deepEqual(res.body.detail.code, "missing_result");
});

test("Express handler: login errors go to next()", async () => {
  const boom = new Error("db down");
  const handler = passkeyExchangeHandler({ verifier: verifier(), login: async () => { throw boom; } });
  let passed;
  await handler({ body: { passkey_result: await result() } }, fakeRes(), (e) => { passed = e; });
  assert.equal(passed, boom);
});

test("CommonJS entry exports the same API", async () => {
  const { createRequire } = await import("node:module");
  const cjs = createRequire(import.meta.url)("../src/index.cjs");
  assert.equal(cjs.PasskeyHubVerifier, PasskeyHubVerifier);
  assert.equal(cjs.RESULT_TYPE, "passkeyhub-result+jwt");
});
