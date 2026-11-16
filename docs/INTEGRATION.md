# Add PasskeyHub to an existing app

Four steps. Steps 2 to 4 are the only changes in your app. The worked example
is the Rovian user app (React + FastAPI), which took **10 files and about 80 lines**.

| Step | Where | Effort |
|---|---|---|
| 1. Register the app | PasskeyHub admin CLI | 1 command |
| 2. Backend: exchange endpoint | your API | 1 endpoint (about 15 lines) |
| 3. Frontend: install + provider | your web app | 1 settings file + 1 wrapper |
| 4. Frontend: place the screens | login page, after login, profile | 3 components |

---

## 1. Register the app in PasskeyHub

```powershell
python -m passkeyhub_service.admin register-app `
  --app-key rovian --name Rovian `
  --rp-id localhost --origin http://localhost:3000 `
  --token-mode introspection --introspection-url http://127.0.0.1:8001/temp/whoami `
  --user-id-template "{account_type}:{identifier}" --username-claim identifier
```

| Option | Meaning |
|---|---|
| `--rp-id` | The domain passkeys are bound to. Use `localhost` locally and your real domain in production. |
| `--origin` | Every exact page origin that may use passkeys. Repeat for several. |
| `--token-mode` | How PasskeyHub recognises your signed-in user from your access token: `introspection` (calls your URL), `hs256` (shared secret) or `jwks` (your public keys). |
| `--introspection-url` | An endpoint that returns the token's claims as JSON for `Authorization: Bearer <token>`, and 401 if the token is invalid. Rovian already had one: `/temp/whoami`. |
| `--user-id-template` | Builds a stable user ID from the claims, e.g. `{sub}`. These claims come back to your backend after sign-in. |
| `--username-claim` | The claim shown as the account name in the passkey dialog. |

Re-running `register-app` updates the app. `list-apps` and `show-app --app-key X` show the result.

## 2. Backend: add the exchange endpoint

```bash
pip install passkeyhub
```

```python
# lm_passkey_exchange.py (Rovian)
from passkeyhub import PasskeyHubVerifier, PasskeyResultError

verifier = PasskeyHubVerifier(issuer=os.getenv("PASSKEYHUB_ISSUER"), app_key="rovian")

@router.post("/temp/passkey/exchange")
async def passkey_exchange(payload: PasskeyExchangeRequest, db = Depends(get_db)):
    try:
        user = verifier.verify(payload.passkey_result)
    except PasskeyResultError as e:
        raise HTTPException(401, detail={"code": e.code, "message": e.message})
    # your OWN login for this user - same response as a password login
    return build_passkey_login_response(db, user.attributes["account_type"], user.attributes["identifier"])
```

Then:
- **Make it public.** The user isn't signed in yet. Rovian: add the path to `PUBLIC_PATHS` in `lm_jwt_auth.py`.
- **Settings:** `PASSKEYHUB_ISSUER=http://localhost:8100`, `PASSKEYHUB_APP_KEY=rovian`.
- **CORS:** if the frontend is on another origin, allow it. Bearer only, no cookies needed.

## 3. Frontend: install and wrap the app

```bash
npm install @fanam/passkeyhub
```

One settings file:

```js
// src/utils/passkeyhub.js
export const passkeyHubConfig = {
  serviceUrl: process.env.REACT_APP_PASSKEYHUB_URL,       // http://localhost:8100
  appKey: process.env.REACT_APP_PASSKEYHUB_APP_KEY,       // rovian
  getAuthToken: () => localStorage.getItem("token"),      // your existing token
  exchangeUrl: `${process.env.REACT_APP_BASE_URL}/temp/passkey/exchange`,
};
```

Wrap the app once:

```jsx
// src/index.js
import { PasskeyHubProvider } from "@fanam/passkeyhub";
import "@fanam/passkeyhub/style.css";

<PasskeyHubProvider {...passkeyHubConfig}><App /></PasskeyHubProvider>
```

**Your login must issue an access token.** PasskeyHub uses it to know who is
adding a passkey. Rovian's user app switched its login call from `/temp/login`
to `/temp/login-jwt`. The session code already stored `access_token`.

## 4. Frontend: place the screens

```jsx
// Login page, under the password form.
// onLoggedIn gets your backend's login response: reuse the password-login handler.
<div className="pk-divider">or</div>
<PasskeyLoginButton onLoggedIn={completeLogin} />

// Once, app-wide, while signed in: invites users who have no passkey yet (every role).
{role && <PasskeyPrompt userId={mail} />}

// Profile / account settings
<ManagePasskeys />
```

## Check it works

- [ ] Password login, then the "Sign in faster next time" prompt, then "Create a passkey" succeeds.
- [ ] The profile lists the passkey with a device name.
- [ ] Sign out, then "Sign in with a passkey" lands on the same dashboard as a password login.
- [ ] The prompt does not appear for a user who already has a passkey.
- [ ] Remove the passkey in the profile; signing in with it now says "wasn't recognised".
- [ ] Open the app on exactly the registered origin (`localhost`, not `127.0.0.1`).

Rovian's automated version of this list: `e2e/rovian-frontend.e2e.mjs`.

## Rovian: files changed

**Frontend** (`apps/user`):

| File | Change |
|---|---|
| `src/utils/passkeyhub.js` | New. PasskeyHub settings. |
| `src/index.js` | Wrap the app in `PasskeyHubProvider` and import the styles. |
| `src/components/new-login/index.jsx` | Add the passkey button under "Log in". |
| `src/components/new-login/handler.js` | Use `/temp/login-jwt`. Move the post-login steps into `completeLogin()`, which password and passkey sign-in share. |
| `src/hooks/use-auth.js` | Use `/temp/login-jwt`. |
| `src/utils/api-routes.js` | Add `API_TEMP_LOGIN_JWT`. |
| `src/App.js` | Add the app-wide `PasskeyPrompt`. |
| `src/components/profile/index.jsx` | Add `ManagePasskeys`. |
| `.env`, `package.json` | PasskeyHub URL and app key, and the SDK dependency. |

**Backend** (`Rovian_Login_Module`):
- `lm_passkey_exchange.py`: the exchange endpoint.
- `lm_1_fastapi.py`: mount the endpoint and add CORS.
- `lm_jwt_auth.py`: add the exchange path to `PUBLIC_PATHS`.
- `lm_passkey_profile.py`: unchanged; it builds the login response.

All WebAuthn code left the Login API.

## Other roles and profile pages

The prompt and sign-in already work for every role. To add passkey management
to another role's profile page, put `<ManagePasskeys />` on it. It identifies the
user from their token, so it needs no props.
