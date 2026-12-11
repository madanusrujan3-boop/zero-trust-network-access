import os
import logging
import secrets
from datetime import datetime
from functools import wraps

from flask import Flask, redirect, url_for, session, render_template, request
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("APP_SECRET_KEY", "change-me-please")

AUTH0_DOMAIN = os.getenv("AUTH0_DOMAIN")
AUTH0_CLIENT_ID = os.getenv("AUTH0_CLIENT_ID")
AUTH0_CLIENT_SECRET = os.getenv("AUTH0_CLIENT_SECRET")
AUTH0_AUDIENCE = os.getenv("AUTH0_AUDIENCE")
NAMESPACE = os.getenv("AUTH0_NAMESPACE", "https://ztna-demo.example.com")

if not AUTH0_DOMAIN:
    raise RuntimeError("AUTH0_DOMAIN is missing. Check your .env file.")
if not AUTH0_CLIENT_ID:
    raise RuntimeError("AUTH0_CLIENT_ID is missing. Check your .env file.")
if not AUTH0_CLIENT_SECRET:
    raise RuntimeError("AUTH0_CLIENT_SECRET is missing. Check your .env file.")

os.makedirs("logs", exist_ok=True)

logging.basicConfig(
    filename="logs/access.log",
    level=logging.INFO,
    format="%(message)s"
)

RESOURCE_CONFIG = {
    "project_lab": {
        "label": "Project Lab",
        "endpoint": "project_lab",
        "path": "/project-lab",
        "summary": "Prototype bench, embedded kits, and simulation systems",
        "segment": "Zone A - 192.168.10.0/24",
        "roles": ("student", "operator", "supervisor", "engineer", "admin"),
        "accent": "#00c6ff",
        "button": "Open Project Lab",
    },
    "design_studio": {
        "label": "Design Studio",
        "endpoint": "design_studio",
        "path": "/design-studio",
        "summary": "CAD tools, source repository, and build workstation",
        "segment": "Zone B - 192.168.20.0/24",
        "roles": ("student", "engineer", "supervisor", "admin"),
        "accent": "#f39c12",
        "button": "Open Design Studio",
    },
    "research_hub": {
        "label": "Research Hub",
        "endpoint": "research_hub",
        "path": "/research-hub",
        "summary": "Project reports, evaluation data, and faculty review records",
        "segment": "Zone C - 192.168.30.0/24",
        "roles": ("supervisor", "engineer", "admin"),
        "accent": "#2ecc71",
        "button": "Open Research Hub",
    },
}

def log_event(user, action, resource):
    entry = (
        f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] "
        f"USER: {user} | ACTION: {action} | RESOURCE: {resource}"
    )
    logging.info(entry)
    print(entry)

# ---------- Auth0 OAuth Setup ----------
oauth = OAuth(app)

auth0 = oauth.register(
    "auth0",
    client_id=AUTH0_CLIENT_ID,
    client_secret=AUTH0_CLIENT_SECRET,
    client_kwargs={"scope": "openid profile email"},
    server_metadata_url=f"https://{AUTH0_DOMAIN}/.well-known/openid-configuration",
)

# ---------- Helpers ----------
def get_user():
    return session.get("user", {})

def get_user_roles():
    roles = get_user().get("roles", [])
    return [r.lower() for r in roles]

def get_user_permissions():
    permissions = get_user().get("permissions", [])
    return [p.lower() for p in permissions]

def get_user_email():
    return get_user().get("email", "unknown")

def get_user_name():
    return get_user().get("name", "User")

def has_any_role(*allowed_roles):
    user_roles = set(get_user_roles())
    return any(role.lower() in user_roles for role in allowed_roles)

def build_resource_cards():
    cards = []
    for resource in RESOURCE_CONFIG.values():
        cards.append(
            {
                "label": resource["label"],
                "path": resource["path"],
                "summary": resource["summary"],
                "segment": resource["segment"],
                "accent": resource["accent"],
                "button": resource["button"],
                "allowed": has_any_role(*resource["roles"]),
            }
        )
    return cards

# ---------- Decorators ----------
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

def require_role(*allowed_roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if "user" not in session:
                return redirect(url_for("login"))

            roles = get_user_roles()
            email = get_user_email()
            resource = request.path

            if any(role in roles for role in [r.lower() for r in allowed_roles]):
                log_event(email, "ACCESS GRANTED", resource)
                return f(*args, **kwargs)

            log_event(email, "ACCESS DENIED", resource)
            return redirect(
                url_for(
                    "denied",
                    resource=resource,
                    role=roles[0] if roles else "unknown"
                )
            )
        return decorated
    return decorator

# ---------- Routes ----------
@app.route("/")
def home():
    return render_template("home.html")

@app.route("/login")
def login():
    nonce = secrets.token_urlsafe(16)
    session["auth_nonce"] = nonce

    redirect_kwargs = {
        "redirect_uri": url_for("callback", _external=True),
        "nonce": nonce
    }

    if AUTH0_AUDIENCE:
        redirect_kwargs["audience"] = AUTH0_AUDIENCE

    return auth0.authorize_redirect(**redirect_kwargs)

@app.route("/callback")
def callback():
    token = auth0.authorize_access_token()

    nonce = session.pop("auth_nonce", None)
    if not nonce:
        return "Login failed: missing nonce in session. Please try logging in again.", 400

    claims = auth0.parse_id_token(token, nonce=nonce)
    userinfo = token.get("userinfo", {})

    name = claims.get("name") or userinfo.get("name") or "User"
    email = claims.get("email") or userinfo.get("email") or "unknown"

    roles = claims.get(f"{NAMESPACE}/roles", [])
    permissions = claims.get("permissions", [])

    session["user"] = {
        "name": name,
        "email": email,
        "roles": roles if isinstance(roles, list) else [],
        "permissions": permissions if isinstance(permissions, list) else []
    }

    return redirect(url_for("dashboard"))

@app.route("/logout")
def logout():
    email = get_user_email()
    log_event(email, "LOGOUT", "/")
    session.clear()

    return redirect(
        f"https://{AUTH0_DOMAIN}/v2/logout"
        f"?returnTo={url_for('home', _external=True)}"
        f"&client_id={AUTH0_CLIENT_ID}"
    )

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template(
        "dashboard.html",
        name=get_user_name(),
        email=get_user_email(),
        roles=get_user_roles(),
        resource_cards=build_resource_cards(),
        is_admin=has_any_role("admin")
    )

@app.route("/project-lab")
@app.route("/scada")
@login_required
@require_role(*RESOURCE_CONFIG["project_lab"]["roles"])
def project_lab():
    resource = RESOURCE_CONFIG["project_lab"]
    return render_template("project_lab.html", name=get_user_name(), resource=resource)

@app.route("/design-studio")
@app.route("/engineering")
@login_required
@require_role(*RESOURCE_CONFIG["design_studio"]["roles"])
def design_studio():
    resource = RESOURCE_CONFIG["design_studio"]
    return render_template("design_studio.html", name=get_user_name(), resource=resource)

@app.route("/research-hub")
@app.route("/datacenter")
@login_required
@require_role(*RESOURCE_CONFIG["research_hub"]["roles"])
def research_hub():
    resource = RESOURCE_CONFIG["research_hub"]
    return render_template("research_hub.html", name=get_user_name(), resource=resource)

@app.route("/denied")
@login_required
def denied():
    resource = request.args.get("resource", "Unknown")
    role = request.args.get("role", "Unknown")
    email = get_user_email()

    return render_template(
        "denied.html",
        resource=resource,
        role=role,
        email=email
    )

@app.route("/logs")
@login_required
@require_role("admin")
def logs():
    try:
        with open("logs/access.log", "r", encoding="utf-8") as f:
            entries = f.readlines()[-20:]
    except Exception:
        entries = ["No logs found."]

    return render_template(
        "dashboard.html",
        name=get_user_name(),
        email=get_user_email(),
        roles=get_user_roles(),
        logs=entries,
        resource_cards=build_resource_cards(),
        is_admin=has_any_role("admin")
    )

@app.route("/debug-user")
@login_required
def debug_user():
    return {
        "session_user": session.get("user", {}),
        "roles": get_user_roles(),
        "permissions": get_user_permissions()
    }

if __name__ == "__main__":
    app.run(debug=True, port=5000)
