# passkeyhub_service/admin.py
#
# Admin CLI: create the tables and register the applications that use PasskeyHub.
#
#   python -m passkeyhub_service.admin init-db
#   python -m passkeyhub_service.admin register-app --app-key rovian --name Rovian \
#       --rp-id localhost --origin http://localhost:3000 \
#       --token-mode introspection --introspection-url http://127.0.0.1:8001/temp/whoami \
#       --user-id-template "{account_type}:{identifier}" --username-claim identifier
#   python -m passkeyhub_service.admin list-apps
#   python -m passkeyhub_service.admin show-app --app-key rovian
#   python -m passkeyhub_service.admin disable-app --app-key rovian
#
# Common login page (login.py):
#   python -m passkeyhub_service.admin setup-login --rp-id localhost --origin http://localhost:8100
#   python -m passkeyhub_service.admin register-login-client --client-id fanam-pay --name "Fanam Pay" \
#       --redirect-uri http://localhost:3000/auth/callback \
#       --post-logout-redirect-uri "http://localhost:3000/auth/login?local=1"
#
# register-app is an upsert: running it again updates the app. Changing --rp-id
# for an app that already has passkeys makes those passkeys unusable.

import argparse
import hashlib
import secrets
import sys

from passkeyhub_service.config import LOGIN_APP_KEY
from passkeyhub_service.db import SessionLocal, create_schema
from passkeyhub_service.identity import template_fields
from passkeyhub_service.models import PkApplication, PkCredential, PkLoginClient

TOKEN_MODES = ("introspection", "hs256", "jwks")


def _find(db, app_key):
    return db.query(PkApplication).filter(PkApplication.app_key == app_key).first()


def cmd_init_db(_args):
    create_schema()
    print("PasskeyHub tables are ready.")


def cmd_register_app(args):
    create_schema()
    if not template_fields(args.user_id_template):
        sys.exit("--user-id-template must name at least one claim, e.g. '{sub}'")
    required = {"introspection": "introspection_url", "hs256": "hs256_secret", "jwks": "jwks_url"}[args.token_mode]
    db = SessionLocal()
    try:
        app = _find(db, args.app_key)
        if not getattr(args, required) and not (app and getattr(app, f"token_{required}")):
            sys.exit(f"--{required.replace('_', '-')} is required for --token-mode {args.token_mode}")

        created = app is None
        if created:
            app = PkApplication(app_key=args.app_key)
            db.add(app)
        elif args.rp_id and app.rp_id != args.rp_id:
            in_use = db.query(PkCredential).filter(PkCredential.application_id == app.id,
                                                   PkCredential.revoked_at.is_(None)).count()
            if in_use and not args.force:
                sys.exit(f"'{args.app_key}' has {in_use} passkeys bound to rp_id '{app.rp_id}'. Changing it makes "
                         "them unusable. Re-run with --force to do it anyway.")

        app.name = args.name or app.name or args.app_key
        app.rp_id = args.rp_id or app.rp_id
        app.rp_name = args.rp_name or app.rp_name or app.name
        if args.origin:
            app.allowed_origins = args.origin
        app.token_mode = args.token_mode
        app.token_introspection_url = args.introspection_url or app.token_introspection_url
        app.token_jwks_url = args.jwks_url or app.token_jwks_url
        app.token_hs256_secret = args.hs256_secret or app.token_hs256_secret
        app.token_issuer = args.token_issuer or app.token_issuer
        app.token_audience = args.token_audience or app.token_audience
        app.user_id_template = args.user_id_template
        app.username_claim = args.username_claim or app.username_claim
        app.display_name_claim = args.display_name_claim or app.display_name_claim
        app.token_claims_path = args.claims_path or app.token_claims_path
        app.is_active = True

        if not app.rp_id or not app.allowed_origins:
            sys.exit("--rp-id and at least one --origin are required for a new application")
        db.commit()
        print(f"{'Registered' if created else 'Updated'} application '{app.app_key}'.")
        _print_app(app)
    finally:
        db.close()


def _print_app(app):
    secret = "(set)" if app.token_hs256_secret else "-"
    rows = [
        ("app_key", app.app_key), ("name", app.name), ("active", app.is_active),
        ("rp_id", app.rp_id), ("rp_name", app.rp_name), ("allowed_origins", ", ".join(app.allowed_origins or [])),
        ("token_mode", app.token_mode), ("introspection_url", app.token_introspection_url or "-"),
        ("jwks_url", app.token_jwks_url or "-"), ("hs256_secret", secret),
        ("token_issuer", app.token_issuer or "-"), ("token_audience", app.token_audience or "-"),
        ("user_id_template", app.user_id_template), ("username_claim", app.username_claim or "(auto)"),
        ("display_name_claim", app.display_name_claim or "(auto)"),
        ("claims_path", app.token_claims_path or "(top level)"),
    ]
    for label, value in rows:
        print(f"  {label:<20} {value}")


def cmd_list_apps(_args):
    db = SessionLocal()
    try:
        apps = db.query(PkApplication).order_by(PkApplication.app_key).all()
        if not apps:
            print("No applications registered yet.")
        for app in apps:
            state = "active" if app.is_active else "disabled"
            print(f"  {app.app_key:<20} {state:<9} rp_id={app.rp_id}  origins={', '.join(app.allowed_origins or [])}")
    finally:
        db.close()


def cmd_show_app(args):
    db = SessionLocal()
    try:
        app = _find(db, args.app_key)
        if not app:
            sys.exit(f"No application '{args.app_key}'")
        _print_app(app)
    finally:
        db.close()


def cmd_disable_app(args):
    db = SessionLocal()
    try:
        app = _find(db, args.app_key)
        if not app:
            sys.exit(f"No application '{args.app_key}'")
        app.is_active = False
        db.commit()
        print(f"Disabled '{args.app_key}'. Its passkeys are kept; register-app re-enables it.")
    finally:
        db.close()


# ── Common login page ───────────────────────────────────────────────────────

def cmd_setup_login(args):
    """Creates or updates the login application: the pk_applications row whose
    passkeys the common login page uses. Its rp_id is the login page's domain."""
    create_schema()
    db = SessionLocal()
    try:
        app = _find(db, LOGIN_APP_KEY)
        created = app is None
        if created:
            app = PkApplication(app_key=LOGIN_APP_KEY, token_mode="introspection", user_id_template="{sub}")
            db.add(app)
        elif app.rp_id != args.rp_id:
            in_use = db.query(PkCredential).filter(PkCredential.application_id == app.id,
                                                   PkCredential.revoked_at.is_(None)).count()
            if in_use and not args.force:
                sys.exit(f"The login page has {in_use} passkeys bound to '{app.rp_id}'. Changing the domain makes "
                         "them unusable. Re-run with --force to do it anyway.")
        app.name = args.name
        app.rp_name = args.name
        app.rp_id = args.rp_id
        app.allowed_origins = args.origin
        app.is_active = True
        db.commit()
        print(f"{'Created' if created else 'Updated'} the login page '{LOGIN_APP_KEY}': "
              f"rp_id={app.rp_id}, origins={', '.join(app.allowed_origins)}")
    finally:
        db.close()


def cmd_register_login_client(args):
    """Connects an app to the common login page. Prints the client secret once
    (on creation or with --new-secret); only its hash is stored."""
    create_schema()
    db = SessionLocal()
    try:
        client = db.query(PkLoginClient).filter(PkLoginClient.client_id == args.client_id).first()
        created = client is None
        secret = None
        if created or args.new_secret:
            secret = secrets.token_urlsafe(32)
        if created:
            client = PkLoginClient(client_id=args.client_id, name=args.name or args.client_id,
                                   client_secret_hash=hashlib.sha256(secret.encode()).hexdigest(),
                                   redirect_uris=args.redirect_uri or [])
            db.add(client)
        if secret and not created:
            client.client_secret_hash = hashlib.sha256(secret.encode()).hexdigest()
        if args.name:
            client.name = args.name
        if args.redirect_uri:
            client.redirect_uris = args.redirect_uri
        if args.post_logout_redirect_uri:
            client.post_logout_redirect_uris = args.post_logout_redirect_uri
        if args.single_sign_on is not None:
            client.single_sign_on = args.single_sign_on
        elif created:
            client.single_sign_on = False
        client.is_active = True
        if not client.redirect_uris:
            sys.exit("At least one --redirect-uri is required")
        db.commit()
        print(f"{'Registered' if created else 'Updated'} login client '{client.client_id}' ({client.name}).")
        print(f"  redirect_uris             {', '.join(client.redirect_uris)}")
        print(f"  post_logout_redirect_uris {', '.join(client.post_logout_redirect_uris or []) or '-'}")
        print(f"  single_sign_on            {'on' if client.single_sign_on else 'off (each app signs in on its own)'}")
        if secret:
            print(f"  client_secret             {secret}")
            print("  Store the secret in the app backend's settings now; it is not shown again.")
    finally:
        db.close()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m passkeyhub_service.admin", description="PasskeyHub admin")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="Create or upgrade the tables").set_defaults(func=cmd_init_db)

    reg = sub.add_parser("register-app", help="Register or update an application")
    reg.add_argument("--app-key", required=True, help="Short id used in URLs, e.g. rovian")
    reg.add_argument("--name")
    reg.add_argument("--rp-id", help="Domain passkeys are bound to, e.g. app.example.com (localhost for local)")
    reg.add_argument("--rp-name", help="Name shown in the passkey dialog")
    reg.add_argument("--origin", action="append", help="Allowed origin; repeat for several")
    reg.add_argument("--token-mode", choices=TOKEN_MODES, default="introspection")
    reg.add_argument("--introspection-url", help="App endpoint that returns the claims for a Bearer token")
    reg.add_argument("--jwks-url", help="App's public keys (token-mode jwks)")
    reg.add_argument("--hs256-secret", help="App's JWT secret (token-mode hs256)")
    reg.add_argument("--token-issuer", help="Expected 'iss' of the app's tokens (hs256/jwks)")
    reg.add_argument("--token-audience", help="Expected 'aud' of the app's tokens (hs256/jwks)")
    reg.add_argument("--user-id-template", default="{sub}", help="e.g. '{sub}' or '{account_type}:{identifier}'")
    reg.add_argument("--username-claim", help="Claim shown as the account name in the passkey dialog")
    reg.add_argument("--display-name-claim")
    reg.add_argument("--claims-path", help="Introspection: where the claims sit in the response, e.g. 'result'")
    reg.add_argument("--force", action="store_true", help="Allow changing rp_id when passkeys exist")
    reg.set_defaults(func=cmd_register_app)

    sub.add_parser("list-apps", help="List applications").set_defaults(func=cmd_list_apps)
    show = sub.add_parser("show-app", help="Show one application")
    show.add_argument("--app-key", required=True)
    show.set_defaults(func=cmd_show_app)
    disable = sub.add_parser("disable-app", help="Disable an application")
    disable.add_argument("--app-key", required=True)
    disable.set_defaults(func=cmd_disable_app)

    login = sub.add_parser("setup-login", help="Create or update the common login page's passkey domain")
    login.add_argument("--rp-id", required=True, help="The login page's domain, e.g. login.fanamdigital.com")
    login.add_argument("--origin", action="append", required=True, help="The login page's origin")
    login.add_argument("--name", default="Fanam", help="Name shown in the passkey dialog")
    login.add_argument("--force", action="store_true", help="Allow changing rp_id when passkeys exist")
    login.set_defaults(func=cmd_setup_login)

    lc = sub.add_parser("register-login-client", help="Connect an app to the common login page")
    lc.add_argument("--client-id", required=True, help="e.g. fanam-pay")
    lc.add_argument("--name", help="Name shown on the login page, e.g. 'Fanam Pay'")
    lc.add_argument("--redirect-uri", action="append", help="Exact return address; repeat for several")
    lc.add_argument("--post-logout-redirect-uri", action="append", help="Where sign-out may return to")
    lc.add_argument("--new-secret", action="store_true", help="Issue a new client secret")
    lc.add_argument("--single-sign-on", action=argparse.BooleanOptionalAction, default=None,
                    help="Share a remembered sign-in with other single-sign-on apps (default: off)")
    lc.set_defaults(func=cmd_register_login_client)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
