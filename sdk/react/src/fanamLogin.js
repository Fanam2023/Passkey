/* Common Fanam login page, for an app's frontend. Framework-agnostic (no React needed).
 *
 *   const login = createFanamLogin({
 *     loginUrl: "https://login.example.com",     // the login page (PasskeyHub's PASSKEYHUB_ISSUER)
 *     clientId: "fanam-guard",
 *     redirectUri: window.location.origin + "/auth/callback",
 *   })
 *
 *   login.signIn({returnTo: "/dashboard"})        // -> login page -> /auth/callback?code&state
 *   login.setUpPasskey({ticket, returnTo})        // ticket from your backend (signed-in user)
 *
 *   // on /auth/callback:
 *   const result = login.readCallback()           // {code, codeVerifier, redirectUri, returnTo} | {error, reason}
 *   // POST {code, code_verifier, redirect_uri} to your backend, which swaps the code for its own tokens.
 *
 *   login.manageUrl()                             // the "My passkeys" page
 *
 * Each app signs in on its own: signing in to one Fanam app doesn't sign in to another, and an
 * app's own Log Out (clear its tokens) affects only that app.
 */

const PENDING_KEY = "fanam_login_pending";

const base64url = (bytes) =>
  btoa(String.fromCharCode(...Array.from(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const randomString = (size) => base64url(crypto.getRandomValues(new Uint8Array(size)));

/* Only a page inside this app: "/x", never "//other.site" or a full address. */
export const safeReturnTo = (path) =>
  typeof path === "string" && path.startsWith("/") && !path.startsWith("//") && !path.startsWith("/\\") ? path : "/";

export function createFanamLogin({ loginUrl, clientId, redirectUri, storage } = {}) {
  if (!loginUrl || !clientId || !redirectUri) throw new Error("loginUrl, clientId and redirectUri are required");
  const base = loginUrl.replace(/\/+$/, "");
  const store = storage || (typeof sessionStorage !== "undefined" ? sessionStorage : null);

  async function go({ returnTo = "/", prompt, ticket } = {}) {
    const state = randomString(16);
    const codeVerifier = randomString(48);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier));
    store?.setItem(PENDING_KEY, JSON.stringify({ state, codeVerifier, returnTo: safeReturnTo(returnTo) }));

    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid",
      state,
      code_challenge: base64url(new Uint8Array(digest)),
      code_challenge_method: "S256",
    });
    if (prompt) params.set("prompt", prompt);
    if (ticket) params.set("link_ticket", ticket);
    window.location.assign(`${base}/oidc/authorize?${params}`);
  }

  return {
    /* Sign in with a passkey on the login page. */
    signIn: ({ returnTo } = {}) => go({ returnTo, prompt: "login" }),

    /* Set up passkey sign-in for the signed-in user: create a passkey, or use the one they already have. */
    setUpPasskey: ({ ticket, returnTo } = {}) => {
      if (!ticket) throw new Error("ticket is required (ask your backend for one)");
      return go({ returnTo, prompt: "create", ticket });
    },

    /* On the callback page: what came back, checked against what was sent. Read once. */
    readCallback(search = window.location.search) {
      const params = new URLSearchParams(search);
      const raw = store?.getItem(PENDING_KEY);
      store?.removeItem(PENDING_KEY);
      let pending = null;
      try { pending = raw ? JSON.parse(raw) : null; } catch { pending = null; }

      const error = params.get("error");
      if (error) {
        // use_app_login: the user chose the app's own login; account_not_linked: the passkey isn't
        // set up for this app yet; cancelled / ticket_expired: back from setting up a passkey.
        return { error, reason: params.get("error_description") || error, returnTo: pending?.returnTo || "/" };
      }
      const code = params.get("code");
      if (!pending || !code || params.get("state") !== pending.state)
        return { error: "invalid_state", reason: "This sign-in link is no longer valid. Please sign in again." };
      return { code, codeVerifier: pending.codeVerifier, redirectUri, returnTo: pending.returnTo };
    },

    /* The login page's "My passkeys" page (list, rename, remove). */
    manageUrl: () => `${base}/account`,
  };
}
