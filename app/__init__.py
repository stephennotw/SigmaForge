import logging
import os
from flask import Flask


def create_app():
    app = Flask(
        __name__,
        template_folder=os.path.join(os.path.dirname(__file__), "..", "templates"),
        static_folder=os.path.join(os.path.dirname(__file__), "..", "static"),
    )
    logging.basicConfig(
        level=os.environ.get("SIGMAFORGE_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # Falls back to a per-process random key; set SIGMAFORGE_SECRET_KEY to keep
    # sessions valid across multiple workers/processes.
    app.config["SECRET_KEY"] = os.environ.get("SIGMAFORGE_SECRET_KEY", os.urandom(32).hex())
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB

    from .routes import main_bp, api_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(api_bp, url_prefix="/api")

    return app
