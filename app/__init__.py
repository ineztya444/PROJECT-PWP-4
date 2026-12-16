from datetime import timedelta
from flask import Flask
from config import SECRET_KEY
from app.routes import main_bp


def create_app():
    if not SECRET_KEY:
        raise RuntimeError("SECRET_KEY belum diisi di file .env")
    app = Flask(__name__)
    app.config.update(SECRET_KEY=SECRET_KEY,
                      PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
                      SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Lax")
    app.register_blueprint(main_bp)
    return app
