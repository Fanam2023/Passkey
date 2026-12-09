# passkeyhub_service/login_page.py
#
# HTML for the common login page. One page, three modes:
#   login       "Sign in with a passkey"
#   not_linked  signed in here, but this app has no account linked to the person
#   create      add a passkey for the app account named in a ticket
# The signed request (req) travels with the page; the page's script calls the
# /oidc/passkey/* or /oidc/enrol/* endpoints and then follows the redirect.

import html
import json
import secrets

from fastapi.responses import HTMLResponse

from passkeyhub_service.config import LOGIN_BRAND_NAME

_STYLE = """
:root{--bg:#f4f6f9;--card:#fff;--fg:#17202b;--muted:#5b6676;--line:#dfe4ea;--accent:#1f5fd1;--accent-fg:#fff;
--error:#b42318;--error-bg:#fdeceb;--ok:#0f7a55;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#0f1318;--card:#171d25;--fg:#e6eaf0;--muted:#9aa5b5;--line:#2a333f;
--accent:#6f9bff;--accent-fg:#0b1020;--error:#ff8a80;--error-bg:#3a1b19;--ok:#55d6a6;color-scheme:dark}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);
font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;padding:24px max(16px,env(safe-area-inset-left))}
.card{width:100%;max-width:400px;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:32px 28px;
display:grid;gap:18px;box-shadow:0 8px 30px rgba(15,25,40,.08)}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;letter-spacing:.02em}
.mark{width:30px;height:30px;border-radius:9px;background:var(--accent);color:var(--accent-fg);display:grid;place-items:center;font-size:15px}
h1{margin:0;font-size:1.35rem;line-height:1.3}
p{margin:0;color:var(--muted)}
.who{color:var(--fg);font-weight:600}
button{font:inherit;font-weight:600;border:0;border-radius:10px;padding:13px 16px;cursor:pointer;width:100%;
background:var(--accent);color:var(--accent-fg);display:flex;align-items:center;justify-content:center;gap:10px}
button:disabled{opacity:.6;cursor:progress}
button.secondary{background:transparent;color:var(--accent);border:1.5px solid var(--line)}
.or{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:13px}
.or::before,.or::after{content:"";flex:1;border-top:1px solid var(--line)}
button:focus-visible,a:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.icon{width:20px;height:20px}
.status{min-height:1.4em;font-size:14px;color:var(--muted)}
.status.error{color:var(--error);background:var(--error-bg);padding:10px 12px;border-radius:8px}
.status.ok{color:var(--ok)}
.alt{text-align:center;font-size:14px}
.alt a{color:var(--accent);font-weight:600;text-decoration:none}
.foot{font-size:12px;color:var(--muted);text-align:center;border-top:1px solid var(--line);padding-top:14px}
"""

_FINGERPRINT = ('<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
                'stroke-linecap="round" aria-hidden="true"><path d="M12 11v3a8 8 0 0 1-1.5 4.6"/>'
                '<path d="M8 13.5a4 4 0 0 1 8 0v.5a12 12 0 0 1-1 4.8"/><path d="M5 14a7 7 0 0 1 14 0"/>'
                '<path d="M5.6 8a8 8 0 0 1 12.8 0"/></svg>')

_SCRIPT = r"""
const cfg = JSON.parse(document.getElementById('cfg').textContent);
const {startAuthentication, startRegistration, browserSupportsWebAuthn} = SimpleWebAuthnBrowser;
const button = document.getElementById('go');
const linkButton = document.getElementById('link');
const status = document.getElementById('status');

function busy(on) { button.disabled = on; if (linkButton) linkButton.disabled = on; }

function deviceName() {
  const ua = navigator.userAgent;
  const os = /iPhone|iPad/.test(ua) ? 'iPhone/iPad' : /Android/.test(ua) ? 'Android' : /Mac OS X/.test(ua) ? 'Mac'
    : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : 'This device';
  const browser = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox'
    : /Safari\//.test(ua) ? 'Safari' : '';
  return browser ? os + ' · ' + browser : os;
}

function show(text, kind) { status.textContent = text || ''; status.className = 'status' + (kind ? ' ' + kind : ''); }

async function post(path, body) {
  const r = await fetch(path, {method: 'POST', headers: {'Content-Type': 'application/json'},
                               credentials: 'same-origin', body: JSON.stringify(body)});
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error((data.detail && data.detail.message) || 'Something went wrong. Please try again.');
  return data;
}

function explain(e) {
  if (e && e.name === 'NotAllowedError') return 'The passkey request was cancelled or timed out. Try again.';
  if (e && e.name === 'InvalidStateError') return 'This device already has a passkey for this account.';
  return (e && e.message) || 'Something went wrong. Please try again.';
}

async function signIn() {
  busy(true); show('Waiting for your passkey…');
  try {
    const {challenge_id, options} = await post('/oidc/passkey/options', {req: cfg.req});
    const credential = await startAuthentication(options);
    const {redirect, linked} = await post('/oidc/passkey/verify', {req: cfg.req, challenge_id, credential});
    show(linked ? 'Signed in. Taking you back to ' + cfg.app + '…' : 'Taking you back to ' + cfg.app + '…', 'ok');
    location.replace(redirect);
  } catch (e) { show(explain(e), 'error'); busy(false); }
}

async function create() {
  busy(true); show('Follow the prompt on your device…');
  try {
    const {challenge_id, options} = await post('/oidc/enrol/options', {req: cfg.req});
    const credential = await startRegistration(options);
    const {redirect} = await post('/oidc/enrol/verify',
                                  {req: cfg.req, challenge_id, credential, friendly_name: deviceName()});
    show('Passkey created. Taking you back to ' + cfg.app + '…', 'ok');
    location.replace(redirect);
  } catch (e) { show(explain(e), 'error'); busy(false); }
}

async function linkExisting() {
  busy(true); show('Use the passkey you already have…');
  try {
    const {challenge_id, options} = await post('/oidc/link/options', {req: cfg.req});
    const credential = await startAuthentication(options);
    const {redirect} = await post('/oidc/link/verify', {req: cfg.req, challenge_id, credential});
    show('Your passkey now works for ' + cfg.app + '. Taking you back…', 'ok');
    location.replace(redirect);
  } catch (e) { show(explain(e), 'error'); busy(false); }
}

if (!browserSupportsWebAuthn()) {
  button.disabled = true;
  show('This browser can\'t use passkeys. Use the app\'s normal login instead.', 'error');
} else if (cfg.mode === 'create') {
  button.addEventListener('click', create);
  linkButton.addEventListener('click', linkExisting);
} else if (cfg.mode === 'login') {
  button.addEventListener('click', signIn);
  signIn();  // one tap: open the passkey prompt straight away (browsers that need a click keep the button)
} else {
  button.addEventListener('click', () => location.assign(cfg.cancel));
}
"""

_COPY = {
    "login": ("Sign in to {app}", "Use your fingerprint, face or device PIN.", "Sign in with a passkey",
              "No passkey yet? <a href=\"{cancel}\">Use your {app} login</a>"),
    "not_linked": ("Your passkey isn't linked to {app} yet",
                   "Sign in to {app} with your usual login, then add your passkey from Settings.",
                   "Continue to {app} login", ""),
    "create": ("Set up passkey sign-in for {app}",
               "Next time, sign in with your fingerprint, face or device PIN. One Fanam passkey works for "
               "every Fanam app.",
               "Create a passkey on this device",
               "<a href=\"/account\">Manage my passkeys</a> · <a href=\"{cancel}\">Cancel</a>"),
}

_LINK_EXISTING = ("<div class=\"or\">or</div>"
                  "<button id=\"link\" type=\"button\" class=\"secondary\">"
                  "I already have a Fanam passkey</button>")


def _headers(nonce: str) -> dict:
    return {
        "Content-Security-Policy": (f"default-src 'none'; script-src 'self' 'nonce-{nonce}'; "
                                    "style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; "
                                    "form-action 'none'; frame-ancestors 'none'; base-uri 'none'"),
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",  # the address can carry a one-time ticket
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }


def _shell(title: str, body: str, nonce: str, status_code: int = 200) -> HTMLResponse:
    brand = html.escape(LOGIN_BRAND_NAME)
    page = (f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{html.escape(title)} · {brand}</title><style>{_STYLE}</style></head><body>"
            f"<main class=\"card\"><div class=\"brand\"><span class=\"mark\">{brand[:1]}</span>{brand}</div>"
            f"{body}<div class=\"foot\">{brand} secure sign-in</div></main></body></html>")
    return HTMLResponse(page, status_code=status_code, headers=_headers(nonce))


def render_page(mode: str, req: str, app_name: str, cancel_url: str, display_name: str = "") -> HTMLResponse:
    nonce = secrets.token_urlsafe(16)
    app = html.escape(app_name)
    cancel = html.escape(cancel_url, quote=True)
    title, lead, action, alt = (part.format(app=app, cancel=cancel) for part in _COPY[mode])
    who = (f"<p>Signed in to {app} as <span class=\"who\">{html.escape(display_name)}</span></p>"
           if mode == "create" and display_name else "")
    cfg = json.dumps({"mode": mode, "req": req, "app": app_name, "cancel": cancel_url}).replace("</", "<\\/")
    body = (f"<h1>{title}</h1>{who}<p>{lead}</p>"
            f"<button id=\"go\" type=\"button\">{_FINGERPRINT}{action}</button>"
            + (_LINK_EXISTING if mode == "create" else "")
            + f"<div id=\"status\" class=\"status\" role=\"status\" aria-live=\"polite\"></div>"
            + (f"<p class=\"alt\">{alt}</p>" if alt else "")
            + f"<script type=\"application/json\" id=\"cfg\">{cfg}</script>"
            f"<script src=\"/oidc/assets/webauthn.js\"></script>"
            f"<script nonce=\"{nonce}\">{_SCRIPT}</script>")
    return _shell(title, body, nonce)


_ACCOUNT_SCRIPT = r"""
const {startAuthentication, browserSupportsWebAuthn} = SimpleWebAuthnBrowser;
const $ = (id) => document.getElementById(id);
const status = $('status');
function show(text, kind) { status.textContent = text || ''; status.className = 'status' + (kind ? ' ' + kind : ''); }

async function call(method, path, body) {
  const r = await fetch(path, {method, credentials: 'same-origin',
    headers: {'Content-Type': 'application/json', 'X-PKH-Account': '1'},
    body: body ? JSON.stringify(body) : undefined});
  const data = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error((data.detail && data.detail.message) || 'Something went wrong.'); e.status = r.status; throw e; }
  return data;
}

const fmt = (s) => s ? new Date(s).toLocaleDateString(undefined, {day: 'numeric', month: 'short', year: 'numeric'}) : 'never';

function row(p) {
  const li = document.createElement('li');
  li.className = 'pk';
  const name = document.createElement('div');
  name.innerHTML = '<strong></strong><small></small>';
  name.querySelector('strong').textContent = p.friendly_name || 'Passkey';
  name.querySelector('small').textContent = 'Added ' + fmt(p.created_at) + ' · last used ' + fmt(p.last_used_at)
    + (p.backed_up ? ' · synced' : ' · this device only');
  const actions = document.createElement('div');
  actions.className = 'actions';
  const rename = document.createElement('button');
  rename.className = 'link'; rename.type = 'button'; rename.textContent = 'Rename';
  rename.onclick = async () => {
    const n = prompt('Name for this passkey', p.friendly_name || '');
    if (!n) return;
    try { await call('PATCH', '/account/api/passkeys/' + p.id, {friendly_name: n}); load(); }
    catch (e) { show(e.message, 'error'); }
  };
  const remove = document.createElement('button');
  remove.className = 'link danger'; remove.type = 'button'; remove.textContent = 'Remove';
  remove.onclick = async () => {
    if (remove.dataset.confirm !== '1') { remove.dataset.confirm = '1'; remove.textContent = 'Confirm remove'; return; }
    try { await call('DELETE', '/account/api/passkeys/' + p.id); show('Passkey removed.', 'ok'); load(); }
    catch (e) { show(e.message, 'error'); }
  };
  actions.append(rename, remove);
  li.append(name, actions);
  return li;
}

async function load() {
  try {
    const me = await call('GET', '/account/api/me');
    $('signin').hidden = true; $('list').hidden = false;
    $('who').textContent = me.display_name;
    $('apps').textContent = me.apps.length ? me.apps.join(', ') : 'No apps yet';
    const ul = $('passkeys'); ul.replaceChildren(...me.passkeys.map(row));
    if (!me.passkeys.length) show('You have no passkeys left. Add one from inside any Fanam app.', 'error');
  } catch (e) {
    if (e.status === 401) { $('signin').hidden = false; $('list').hidden = true; } else show(e.message, 'error');
  }
}

$('go').addEventListener('click', async () => {
  $('go').disabled = true; show('Waiting for your passkey…');
  try {
    const {challenge_id, options} = await call('POST', '/account/signin/options');
    const credential = await startAuthentication(options);
    await call('POST', '/account/signin/verify', {challenge_id, credential});
    show(''); load();
  } catch (e) {
    show(e.name === 'NotAllowedError' ? 'The passkey request was cancelled or timed out.' : e.message, 'error');
  }
  $('go').disabled = false;
});
$('out').addEventListener('click', async () => { await call('POST', '/account/signout').catch(() => {}); load(); });
if (!browserSupportsWebAuthn()) { $('go').disabled = true; show('This browser can\'t use passkeys.', 'error'); }
load();
"""

_ACCOUNT_STYLE = """
.pk{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:12px 0;border-top:1px solid var(--line)}
.pk small{display:block;color:var(--muted);font-size:12.5px}
ul{list-style:none;margin:0;padding:0}
.actions{display:flex;gap:4px;flex-shrink:0}
button.link{width:auto;background:none;color:var(--accent);padding:6px 8px;font-size:13.5px}
button.link.danger{color:var(--error)}
.meta{font-size:13.5px}
"""


def render_account() -> HTMLResponse:
    nonce = secrets.token_urlsafe(16)
    body = (f"<style>{_ACCOUNT_STYLE}</style>"
            "<h1>My passkeys</h1>"
            "<section id=\"signin\" hidden><p>Sign in with your passkey to see the passkeys on your devices "
            "and the Fanam apps you use them for.</p>"
            f"<button id=\"go\" type=\"button\">{_FINGERPRINT}Sign in with a passkey</button></section>"
            "<section id=\"list\" hidden><p class=\"meta\">Signed in as <span id=\"who\" class=\"who\"></span><br>"
            "Used for: <span id=\"apps\" class=\"who\"></span></p>"
            "<ul id=\"passkeys\"></ul>"
            "<p class=\"meta\">Lost a device? Remove its passkey here. To add a passkey on another device, sign in "
            "to any Fanam app there and choose Passkeys in its settings.</p>"
            "<button id=\"out\" type=\"button\" class=\"secondary\">Sign out of this page</button></section>"
            "<div id=\"status\" class=\"status\" role=\"status\" aria-live=\"polite\"></div>"
            "<script src=\"/oidc/assets/webauthn.js\"></script>"
            f"<script nonce=\"{nonce}\">{_ACCOUNT_SCRIPT}</script>")
    return _shell("My passkeys", body, nonce)


def render_error(message: str, status_code: int = 400) -> HTMLResponse:
    nonce = secrets.token_urlsafe(16)
    return _shell("Can't sign in", f"<h1>Can't sign in</h1><p>{html.escape(message)}</p>"
                  "<p>Go back to the app and try again.</p>", nonce, status_code)


def render_message(title: str, message: str) -> HTMLResponse:
    nonce = secrets.token_urlsafe(16)
    return _shell(title, f"<h1>{html.escape(title)}</h1><p>{html.escape(message)}</p>", nonce)
