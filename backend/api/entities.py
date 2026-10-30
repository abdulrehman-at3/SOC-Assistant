"""/api/users, /api/hosts, /api/ip, /api/search, /api/dashboard (spec sections 5, 9-11, 29)."""
from flask import Blueprint, jsonify, request

from ..authentication.security import current_user, login_required
from ..correlation.profiles import host_profile, ip_profile, user_profile
from ..database import get_db
from ..errors import bad_request, not_found
from ..models import alerts as alerts_model
from ..models import investigations as inv_model
from ..services import stats_service
from ..services.settings import get_settings
from ..threat_intel.service import ThreatIntel
from ..utils import classify_ip, like_escape
from .common import HOST_PATH_RE, USERNAME_PATH_RE, check_path

bp = Blueprint("entities", __name__, url_prefix="/api")


@bp.get("/dashboard")
@login_required
def dashboard():
    return jsonify(stats_service.dashboard(get_db()))


@bp.get("/users/<username>")
@login_required
def user(username):
    db = get_db()
    prof = user_profile(db, check_path(username, USERNAME_PATH_RE, "User"), get_settings(db))
    if not prof:
        raise not_found("User")
    return jsonify(prof)


@bp.get("/hosts/<hostname>")
@login_required
def host(hostname):
    db = get_db()
    prof = host_profile(db, check_path(hostname, HOST_PATH_RE, "Host"), get_settings(db))
    if not prof:
        raise not_found("Host")
    return jsonify(prof)


@bp.get("/ip/<ip>")
@login_required
def ip(ip):
    db = get_db()
    if not classify_ip(ip)["valid"]:
        raise bad_request("Not a valid IP address", {"ip": "Invalid"})
    return jsonify(ip_profile(db, ip.strip(), ThreatIntel(db)))


@bp.get("/search")
@login_required
def search():
    q = (request.args.get("q") or "").strip()
    if len(q) < 2:
        raise bad_request("Enter at least 2 characters", {"q": "Too short"})
    db, like = get_db(), "%" + like_escape(q[:100]) + "%"
    alerts = alerts_model.list_alerts(db, {"q": q, "per_page": "6"})["items"]
    cases = inv_model.list_cases(db, {"q": q, "per_page": "6"})["items"]
    hosts = db.all("SELECT hostname, ip_address, operating_system FROM hosts WHERE hostname LIKE ? ESCAPE '\\' "
                   "OR ip_address LIKE ? ESCAPE '\\' ORDER BY hostname LIMIT 6", (like, like))
    users = db.all("SELECT username, full_name, department FROM users WHERE username LIKE ? ESCAPE '\\' "
                   "OR full_name LIKE ? ESCAPE '\\' ORDER BY username LIMIT 6", (like, like))
    ips = []
    if classify_ip(q)["valid"]:
        ips.append({"ip": q, "tags": classify_ip(q)["tags"]})
    return jsonify({"q": q, "alerts": alerts, "investigations": cases, "hosts": hosts, "users": users, "ips": ips})
