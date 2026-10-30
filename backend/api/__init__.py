"""REST API blueprints."""


def register_blueprints(app):
    from ..authentication.routes import bp as auth_bp
    from .admin import bp as admin_bp
    from .alerts import bp as alerts_bp
    from .entities import bp as entities_bp
    from .investigations import bp as investigations_bp

    for blueprint in (auth_bp, alerts_bp, investigations_bp, entities_bp, admin_bp):
        app.register_blueprint(blueprint)
