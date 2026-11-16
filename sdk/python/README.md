# passkeyhub (backend SDK)

Verifies PasskeyHub sign-in results on your backend. This is the only backend
code an application needs: no WebAuthn, no keys, no secrets.

```bash
pip install passkeyhub
```

## Add one endpoint

The frontend SDK (`@fanam/passkeyhub`) posts `{ "passkey_result": "<jwt>" }` to
this endpoint after a passkey sign-in. Verify it, then run **your own** login
for that user and return what your password login returns.

```python
from fastapi import HTTPException
from pydantic import BaseModel
from passkeyhub import PasskeyHubVerifier, PasskeyResultError

verifier = PasskeyHubVerifier(issuer="https://passkeyhub.example.com", app_key="my-app")

class PasskeyExchange(BaseModel):
    passkey_result: str

@app.post("/auth/passkey/exchange")
def passkey_exchange(body: PasskeyExchange):
    try:
        user = verifier.verify(body.passkey_result)
    except PasskeyResultError as e:
        raise HTTPException(401, detail={"code": e.code, "message": e.message})
    return my_existing_login(user.external_user_id)      # your normal session/tokens
```

The endpoint must be reachable without a login token, since the user isn't
signed in yet.

## What `verify()` checks

| Check | Error code |
|---|---|
| Signed by PasskeyHub (keys from `<issuer>/.well-known/jwks.json`, cached) | `invalid_result`, `keys_unavailable` |
| Issued for your `app_key` | `wrong_application` |
| Not expired (60 s) | `expired_result` |
| Not used before | `result_already_used` |

`user.external_user_id` is the ID your `user_id_template` produced at
registration. `user.attributes` holds the claims that template used.

## Several backend instances

The default replay cache is per process. Behind a load balancer, pass a
shared one with a `mark_used(jti, expires_at) -> bool` method:

```python
class RedisReplayCache:
    def __init__(self, redis): self.redis = redis
    def mark_used(self, jti, expires_at):
        ttl = max(1, int(expires_at - time.time()))
        return bool(self.redis.set(f"passkeyhub:jti:{jti}", 1, nx=True, ex=ttl))

verifier = PasskeyHubVerifier(issuer=..., app_key=..., replay_cache=RedisReplayCache(redis))
```
