"use strict";

// PasskeyHub backend SDK for Node.js. Same rules and error codes as the
// Python SDK (sdk/python/passkeyhub/verifier.py):
//   ES256 only, typ passkeyhub-result+jwt, issuer, audience = app key,
//   not expired, and each result (jti) accepted once.

const jose = require("jose");

const RESULT_TYPE = "passkeyhub-result+jwt";
const REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "sub", "jti"];

/** The passkey result is missing, forged, expired, for another app, or already used.
 *  `code` is stable; reply 401 to the browser. */
class PasskeyResultError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "PasskeyResultError";
    this.code = code;
  }
}

/** Remembers used result IDs until they expire, so each result logs in once.
 *  Per process: with several instances behind a load balancer, pass a shared
 *  cache with the same `markUsed(jti, expiresAtSeconds) -> boolean | Promise<boolean>`,
 *  e.g. Redis: `(await redis.set("pkh:" + jti, "1", "EXAT", expiresAt, "NX")) === "OK"`. */
class InMemoryReplayCache {
  constructor() {
    this.seen = new Map();
  }

  markUsed(jti, expiresAtSeconds) {
    const now = Date.now() / 1000;
    for (const [key, exp] of this.seen) if (exp < now) this.seen.delete(key);
    if (this.seen.has(jti)) return false;
    this.seen.set(jti, expiresAtSeconds);
    return true;
  }
}

/** Verifies PasskeyHub sign-in results for one application.
 *
 *  issuer       PasskeyHub's public base URL (its PASSKEYHUB_ISSUER).
 *  appKey       Your application's key in PasskeyHub.
 *  jwksUrl      Defaults to <issuer>/.well-known/jwks.json; keys are cached.
 *  replayCache  Defaults to an in-process cache (see InMemoryReplayCache).
 *  clockTolerance  Allowed clock skew in seconds (default 5).
 *  jwks         Optional key set (e.g. jose.createLocalJWKSet) instead of fetching jwksUrl. */
class PasskeyHubVerifier {
  constructor({ issuer, appKey, jwksUrl, replayCache, clockTolerance = 5, jwks } = {}) {
    if (!issuer || !appKey) throw new Error("issuer and appKey are required");
    this.issuer = issuer.replace(/\/+$/, "");
    this.appKey = appKey;
    this.clockTolerance = clockTolerance;
    this.replayCache = replayCache || new InMemoryReplayCache();
    this.jwks = jwks || jose.createRemoteJWKSet(new URL(jwksUrl || `${this.issuer}/.well-known/jwks.json`), {
      cacheMaxAge: 5 * 60 * 1000,
      cooldownDuration: 30 * 1000,
    });
  }

  /** @returns {Promise<{externalUserId: string, attributes: object, credentialId?: string, claims: object}>} */
  async verify(result) {
    if (!result || typeof result !== "string") {
      throw new PasskeyResultError("missing_result", "No passkey result was sent");
    }

    let header;
    try {
      header = jose.decodeProtectedHeader(result);
    } catch {
      throw new PasskeyResultError("invalid_result", "The passkey result is malformed");
    }
    if (header.typ !== RESULT_TYPE || header.alg !== "ES256") {
      throw new PasskeyResultError("invalid_result", "Not a PasskeyHub result");
    }

    let claims;
    try {
      ({ payload: claims } = await jose.jwtVerify(result, this.jwks, {
        issuer: this.issuer,
        audience: this.appKey,
        algorithms: ["ES256"],
        typ: RESULT_TYPE,
        clockTolerance: this.clockTolerance,
        requiredClaims: REQUIRED_CLAIMS,
      }));
    } catch (error) {
      throw toResultError(error);
    }

    const firstUse = await this.replayCache.markUsed(claims.jti, Number(claims.exp) + this.clockTolerance);
    if (!firstUse) throw new PasskeyResultError("result_already_used", "This passkey result was already used");

    return {
      externalUserId: claims.sub,
      attributes: { ...(claims.attrs || {}) },
      credentialId: claims.cid,
      claims,
    };
  }
}

function toResultError(error) {
  const code = error && error.code;
  if (code === "ERR_JWT_EXPIRED") {
    return new PasskeyResultError("expired_result", "The passkey result has expired; sign in again");
  }
  if (code === "ERR_JWT_CLAIM_VALIDATION_FAILED" && error.claim === "aud") {
    return new PasskeyResultError("wrong_application", "The passkey result is for another application");
  }
  if (code === "ERR_JWKS_NO_MATCHING_KEY" || code === "ERR_JWKS_TIMEOUT" || code === "ERR_JWKS_INVALID"
      || code === "ERR_JWKS_MULTIPLE_MATCHING_KEYS" || !(error instanceof jose.errors.JOSEError)) {
    // Not a JOSE verdict on the token itself: the keys could not be loaded (network, bad JWKS).
    return new PasskeyResultError("keys_unavailable", "Could not load PasskeyHub's public keys");
  }
  return new PasskeyResultError("invalid_result", "The passkey result could not be verified");
}

/** Express / Connect handler for your exchange endpoint.
 *
 *    app.post("/auth/passkey/exchange", express.json(), passkeyExchangeHandler({
 *      verifier,
 *      login: async (user, req) => myExistingLoginResponse(user.externalUserId),
 *    }));
 *
 *  Replies 201 with whatever `login` returns, or 401 { detail: { code, message } }. */
function passkeyExchangeHandler({ verifier, login, field = "passkey_result", status = 201 }) {
  if (!verifier || typeof login !== "function") throw new Error("verifier and login are required");
  return async function passkeyExchange(req, res, next) {
    let user;
    try {
      user = await verifier.verify(req.body && req.body[field]);
    } catch (error) {
      if (error instanceof PasskeyResultError) {
        return res.status(401).json({ detail: { code: error.code, message: error.message } });
      }
      return next(error);
    }
    try {
      const response = await login(user, req, res);
      if (!res.headersSent) res.status(status).json(response);
    } catch (error) {
      next(error);
    }
  };
}

module.exports = {
  RESULT_TYPE,
  PasskeyResultError,
  InMemoryReplayCache,
  PasskeyHubVerifier,
  passkeyExchangeHandler,
};
