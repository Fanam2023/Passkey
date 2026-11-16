# @fanam/passkeyhub

PasskeyHub frontend SDK for React 18+: passkey sign-in, a post-login "create a
passkey" prompt and a manage-passkeys section. It talks to a PasskeyHub service.

```bash
npm install @fanam/passkeyhub
```

This is a private package. Your app needs an `.npmrc` with read access:

```
@fanam:registry=https://registry.npmjs.org/
//registry.npmjs.org/:_authToken=${NPM_TOKEN}
```

## Set up once

```jsx
import { PasskeyHubProvider } from "@fanam/passkeyhub";
import "@fanam/passkeyhub/style.css";

<PasskeyHubProvider
  serviceUrl="https://passkeyhub.example.com"
  appKey="my-app"
  getAuthToken={() => localStorage.getItem("token")}       // your app's access token
  exchangeUrl="https://api.example.com/auth/passkey/exchange"
>
  <App />
</PasskeyHubProvider>
```

| Setting | Notes |
|---|---|
| `serviceUrl`, `appKey` | Where PasskeyHub runs and your app's key in it |
| `getAuthToken` | Your existing access token. PasskeyHub uses it to know who adds or manages passkeys. |
| `exchangeUrl` | Your backend endpoint (passkeyhub backend SDK) that turns a passkey result into your normal login response |
| `exchange` | Alternative to `exchangeUrl`: `async (passkeyResult) => loginResponse`, e.g. to use your own HTTP client |
| `exchangeHeaders`, `exchangeCredentials` | Extra headers / fetch credentials mode for the exchange call (default `"same-origin"`) |

## Screens

| Component | Where | Notes |
|---|---|---|
| `<PasskeyLoginButton onLoggedIn={fn} />` | Login page | `fn` receives your backend's login response. Reuse your password-login handler. Hidden if the browser has no passkey support. |
| `<PasskeyPrompt userId={email} />` | Once, while signed in | Appears only for users with no passkey. "Not now" asks again after 7 days. Props: `open`, `onClose(reason)`, `remindAfterDays`, `inline`, `checkExisting`, `labels`. |
| `<ManagePasskeys />` | Profile / settings | Lists, adds and removes the signed-in user's passkeys |
| `<Passkey />` | Anywhere | Simple card with register and sign-in buttons |

Every component accepts the provider's settings as props, which override the provider.

## Hook and plain client

```jsx
const { register, login, isSupported, isLoading, error } = usePasskey({ onLoggedIn });
```

```js
import { createPasskeyClient } from "@fanam/passkeyhub";
const client = createPasskeyClient({ serviceUrl, appKey, getAuthToken, exchangeUrl });
await client.register();
const session = await client.login();
await client.listPasskeys();
await client.deletePasskey({ credentialId });
```

## Errors

Every call throws a `PasskeyError` with a stable `code`. `err.serverCode` holds
the server's code when there is one. `friendlyError(err)` gives a user-facing message.

| Code | Meaning |
|---|---|
| `NOT_SUPPORTED` | The browser or site can't use passkeys. Show password login only. |
| `CANCELLED` | The user closed the prompt, or it timed out |
| `ALREADY_REGISTERED` | This device already has a passkey for the account |
| `VERIFICATION_FAILED` | The passkey or the sign-in result was rejected |
| `UNAUTHORIZED` | No valid app token. Sign in again. |
| `CONFIG_ERROR` | `serviceUrl` or `appKey` is missing |
| `SERVER_ERROR`, `NETWORK_ERROR`, `UNKNOWN` | Anything else |

## Theming

The components use the host app's font by default. Override `--pk-*` variables
to match your brand:

```css
:root { --pk-primary: #0f766e; --pk-primary-hover: #115e59; --pk-radius: 8px; }
```

Other variables: `--pk-font`, `--pk-text`, `--pk-text-muted`, `--pk-surface`,
`--pk-border`, `--pk-danger`, `--pk-success`, `--pk-shadow`, `--pk-overlay`.

## Requirements

- React 18+
- HTTPS (or `localhost`) on an origin registered for your app in PasskeyHub

## Changelog

- **3.0.0** - Renamed to `@fanam/passkeyhub`.
  - Works with the PasskeyHub service via `PasskeyHubProvider` (`serviceUrl`, `appKey`, `exchangeUrl`).
  - `PasskeyPrompt` skips users who already have a passkey.
  - Components use the host font and are protected against host-app element styles.
  - Breaking: the 2.x `preset` / `endpoints` / `userId` options and `useCustomHook` are removed.
