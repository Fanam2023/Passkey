import {
  startRegistration,
  startAuthentication,
  browserSupportsWebAuthn,
  browserSupportsWebAuthnAutofill,
  platformAuthenticatorIsAvailable,
} from "@simplewebauthn/browser";
import { PasskeyError, toPasskeyError } from "./errors.js";

// PasskeyHub error codes -> PasskeyError codes
const SERVER_CODE_MAP = {
  credential_exists: "ALREADY_REGISTERED",
  verification_failed: "VERIFICATION_FAILED",
  authentication_failed: "VERIFICATION_FAILED",
  invalid_challenge: "VERIFICATION_FAILED",
  unauthorized: "UNAUTHORIZED",
  // returned by the app's exchange endpoint (passkeyhub backend SDK)
  invalid_result: "VERIFICATION_FAILED",
  expired_result: "VERIFICATION_FAILED",
  result_already_used: "VERIFICATION_FAILED",
  wrong_application: "VERIFICATION_FAILED",
};

/** Message and machine code from an error body: { detail: "..." | { code, message } }, { error }, { message }. */
function parseErrorBody(data) {
  if (!data) return {};
  const detail = data.detail;
  if (detail && typeof detail === "object" && !Array.isArray(detail)) {
    return { message: detail.message, serverCode: detail.code };
  }
  if (typeof detail === "string") return { message: detail };
  return { message: data.error || data.message, serverCode: data.code };
}

/** A default label for a new passkey, e.g. "Windows" or "Android". Null if unknown. */
function guessDeviceName() {
  if (typeof navigator === "undefined") return null;
  const platform = (navigator.userAgentData && navigator.userAgentData.platform) || "";
  if (platform) return platform;
  const ua = navigator.userAgent || "";
  const known = [
    [/Android/i, "Android"],
    [/iPhone|iPad|iPod/i, "iPhone / iPad"],
    [/Mac OS X|Macintosh/i, "Mac"],
    [/Windows/i, "Windows"],
    [/CrOS/i, "Chromebook"],
    [/Linux/i, "Linux"],
  ];
  const match = known.find(([re]) => re.test(ua));
  return match ? match[1] : null;
}

async function readJson(res) {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return { message: text };
  }
}

async function send(url, { method = "POST", body, headers = {}, credentials = "omit" } = {}) {
  const allHeaders = { ...headers };
  if (body !== undefined) allHeaders["Content-Type"] = "application/json";
  let res;
  try {
    res = await fetch(url, {
      method,
      headers: allHeaders,
      credentials,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (err) {
    throw new PasskeyError("NETWORK_ERROR", "Could not reach the server.", err);
  }
  const data = await readJson(res);
  if (!res.ok) {
    const { message, serverCode } = parseErrorBody(data);
    let code = SERVER_CODE_MAP[serverCode] || "SERVER_ERROR";
    if (res.status === 401 && !serverCode) code = "UNAUTHORIZED";
    const err = new PasskeyError(code, message || `Server returned ${res.status}`, data);
    err.status = res.status;
    err.serverCode = serverCode;
    throw err;
  }
  return data;
}

/**
 * Framework-agnostic PasskeyHub client.
 *
 * @param {object}   config
 * @param {string}   config.serviceUrl        PasskeyHub base URL, e.g. "https://passkeyhub.example.com"
 * @param {string}   config.appKey            Your application's key in PasskeyHub
 * @param {Function} [config.getAuthToken]    () => your app's access token (string | Promise). Needed to
 *                                            add, list and remove passkeys - PasskeyHub uses it to know who
 *                                            the user is. Not needed for sign-in.
 * @param {string}   [config.exchangeUrl]     Your backend endpoint that turns a passkey result into your
 *                                            normal login response (passkeyhub backend SDK).
 * @param {Function} [config.exchange]        Alternative to exchangeUrl: async (passkeyResult) => loginResponse,
 *                                            e.g. to call it through your own HTTP client.
 * @param {object}   [config.exchangeHeaders] Extra headers for the exchange call.
 * @param {string}   [config.exchangeCredentials="same-origin"] fetch credentials mode for the exchange call
 *                                            ("include" if your backend sets a session cookie cross-origin).
 * @param {object}   [config.headers]         Extra headers for PasskeyHub calls.
 */
export function createPasskeyClient(config = {}) {
  const {
    serviceUrl,
    appKey,
    getAuthToken,
    exchangeUrl,
    exchange,
    exchangeHeaders = {},
    exchangeCredentials = "same-origin",
    headers: extraHeaders = {},
  } = config;

  const base = serviceUrl && appKey
    ? `${String(serviceUrl).replace(/\/+$/, "")}/v1/apps/${encodeURIComponent(appKey)}`
    : null;

  function requireConfig() {
    if (!base) {
      throw new PasskeyError("CONFIG_ERROR", "PasskeyHub is not configured: serviceUrl and appKey are required.");
    }
  }

  async function authHeaders() {
    const headers = { ...extraHeaders };
    const token = getAuthToken ? await getAuthToken() : null;
    if (!token) {
      throw new PasskeyError("UNAUTHORIZED", "Sign in first to manage passkeys.");
    }
    headers.Authorization = `Bearer ${token}`;
    return headers;
  }

  function assertSupported() {
    if (!browserSupportsWebAuthn()) {
      throw new PasskeyError("NOT_SUPPORTED", "Passkeys are not supported in this browser.");
    }
  }

  async function exchangeResult(passkeyResult) {
    if (exchange) return exchange(passkeyResult);
    if (exchangeUrl) {
      return send(exchangeUrl, {
        body: { passkey_result: passkeyResult },
        headers: exchangeHeaders,
        credentials: exchangeCredentials,
      });
    }
    // No exchange configured: hand the raw result to the caller.
    return { passkey_result: passkeyResult };
  }

  return {
    /** true if the browser supports WebAuthn at all */
    isSupported: () => browserSupportsWebAuthn(),
    /** true if passkeys can be offered in the username field's autofill */
    isAutofillSupported: () => browserSupportsWebAuthnAutofill(),
    /** true if the device has a built-in authenticator (Touch ID, Windows Hello, ...) */
    isPlatformAvailable: () => platformAuthenticatorIsAvailable(),

    /**
     * Create a passkey for the signed-in user (identified by getAuthToken()).
     * @param {object} [opts]
     * @param {string} [opts.friendlyName]  Label shown in the passkey list; defaults to the device type.
     */
    async register({ friendlyName } = {}) {
      try {
        requireConfig();
        assertSupported();
        const headers = await authHeaders();
        const { challenge_id, options } = await send(`${base}/registration/options`, { headers });
        const credential = await startRegistration(options);
        const name = friendlyName || guessDeviceName();
        const body = { challenge_id, credential };
        if (name) body.friendly_name = name;
        return await send(`${base}/registration/verify`, { headers: await authHeaders(), body });
      } catch (err) {
        throw toPasskeyError(err);
      }
    },

    /**
     * Sign in with a passkey (no username needed). Resolves with your backend's
     * login response when exchangeUrl / exchange is configured.
     * @param {object}  [opts]
     * @param {boolean} [opts.autofill] Browser autofill (conditional UI); the username input needs
     *                                  autocomplete="username webauthn".
     */
    async login({ autofill = false } = {}) {
      try {
        requireConfig();
        assertSupported();
        const { challenge_id, options } = await send(`${base}/authentication/options`, { headers: extraHeaders });
        const credential = await startAuthentication(options, autofill);
        const { result } = await send(`${base}/authentication/verify`, {
          headers: extraHeaders,
          body: { challenge_id, credential },
        });
        return await exchangeResult(result);
      } catch (err) {
        throw toPasskeyError(err);
      }
    },

    /** The signed-in user's passkeys. Always resolves with an array. */
    async listPasskeys() {
      try {
        requireConfig();
        const data = await send(`${base}/credentials`, { method: "GET", headers: await authHeaders() });
        return (data && data.credentials) || [];
      } catch (err) {
        throw toPasskeyError(err);
      }
    },

    /** Remove one of the signed-in user's passkeys. */
    async deletePasskey({ credentialId } = {}) {
      try {
        requireConfig();
        if (!credentialId) throw new PasskeyError("UNKNOWN", "credentialId is required");
        return await send(`${base}/credentials/${encodeURIComponent(credentialId)}`, {
          method: "DELETE",
          headers: await authHeaders(),
        });
      } catch (err) {
        throw toPasskeyError(err);
      }
    },
  };
}
