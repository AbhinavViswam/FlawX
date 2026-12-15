"""Flask settings for the FlawX demo shop (loaded with app.config.from_object). DELIBERATELY VULNERABLE."""

import os

DEBUG = True
SECRET_KEY = "flawx-demo-fake-config-secret"
SESSION_COOKIE_SECURE = False
WTF_CSRF_ENABLED = False
MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", str(1024 * 1024)))
