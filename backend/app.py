"""Flask application factory: security headers, CSRF/session guards, JSON errors, SPA hosting."""
import logging
import mimetypes
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

from .authentication.security import check_csrf, enforce_idle_timeout
from .config import load_config
from .database import close_db, connect, init_schema
from .errors import ApiError

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")


def _bootstrap_db(app):
    db = connect(app.config["DATABASE"])
    try:
        init_schema(db)
        if app.config["AUTO_SEED"] and db.val("SELECT COUNT(*) FROM analysts", (), 0) == 0:
            from .services.ingest import seed_database
            seed_database(db, app.config["DATA_DIR"], admin_password=app.config["DEMO_ADMIN_PASSWORD"],
                          analyst_password=app.config["DEMO_ANALYST_PASSWORD"],
                          hash_method=app.config["PASSWORD_HASH_METHOD"])
            app.logger.warning("Demo dataset loaded. Demo accounts use documented demo passwords - change them "
                               "(or run with SOCASSIST_ENV=production and your own accounts) before any real use.")
    finally:
        db.close()


def create_app(config=None):
    for ext, mime in ((".js", "text/javascript"), (".mjs", "text/javascript"), (".css", "text/css"),
                      (".svg", "image/svg+xml"), (".json", "application/json")):
        mimetypes.add_type(mime, ext)          # Windows registries sometimes map .js to text/plain
    app = Flask(__name__, static_folder=None)
    app.config.update(load_config())
    if config:
        app.config.update(config)
    app.json.sort_keys = False
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    _bootstrap_db(app)
    app.teardown_appcontext(close_db)

    from .api import register_blueprints
    register_blueprints(app)
    frontend = Path(app.config["FRONTEND_DIR"])

    @app.before_request
    def api_guard():
        if not request.path.startswith("/api/"):
            return
        enforce_idle_timeout()
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            check_csrf()
            if request.content_length and not request.is_json:
                raise ApiError(415, "unsupported_media_type", "Content-Type must be application/json")

    @app.after_request
    def security_headers(resp):
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if app.config["SESSION_COOKIE_SECURE"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        else:
            resp.headers.setdefault("Cache-Control", "no-cache")
        return resp

    @app.errorhandler(ApiError)
    def handle_api_error(err):
        resp = jsonify(err.to_dict())
        resp.status_code = err.status
        for key, value in err.headers.items():
            resp.headers[key] = value
        return resp

    @app.errorhandler(HTTPException)
    def handle_http_error(err):
        if request.path.startswith("/api/"):
            resp = jsonify({"error": {"code": err.name.lower().replace(" ", "_"), "message": err.description}})
            resp.status_code = err.code
            return resp
        return err

    @app.errorhandler(Exception)
    def handle_unexpected(err):
        app.logger.exception("Unhandled error on %s %s", request.method, request.path)   # details stay in the server log
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "internal_error", "message": "An unexpected error occurred"}}), 500
        return "Internal server error", 500

    @app.get("/")
    def index():
        return send_from_directory(frontend, "index.html")

    @app.get("/<path:path>")
    def static_files(path):
        if path.startswith("api/"):
            abort(404)
        return send_from_directory(frontend, path)       # safe_join blocks path traversal

    return app
