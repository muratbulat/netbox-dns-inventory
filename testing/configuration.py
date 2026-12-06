"""NetBox configuration used by CI to test NetBox DNS Inventory. Test-only values; never use in production."""

import os

ALLOWED_HOSTS = ["*"]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.getenv("DB_NAME", "netbox"),
        "USER": os.getenv("DB_USER", "netbox"),
        "PASSWORD": os.getenv("DB_PASSWORD", "netbox"),
        "HOST": os.getenv("DB_HOST", "localhost"),
        "PORT": os.getenv("DB_PORT", "5432"),
        "CONN_MAX_AGE": 300,
    }
}

REDIS = {
    "tasks": {
        "HOST": os.getenv("REDIS_HOST", "localhost"),
        "PORT": int(os.getenv("REDIS_PORT", "6379")),
        "PASSWORD": "",
        "DATABASE": 0,
        "SSL": False,
    },
    "caching": {
        "HOST": os.getenv("REDIS_HOST", "localhost"),
        "PORT": int(os.getenv("REDIS_PORT", "6379")),
        "PASSWORD": "",
        "DATABASE": 1,
        "SSL": False,
    },
}

SECRET_KEY = "ci-only-secret-key-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ"
API_TOKEN_PEPPERS = {1: "ci-only-pepper-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ"}

# DEBUG must stay False: django-debug-toolbar refuses to run under the test runner otherwise.
DEBUG = False
LOGIN_REQUIRED = True
TIME_ZONE = "UTC"

PLUGINS = ["netbox_dns_inventory"]
PLUGINS_CONFIG: dict[str, dict[str, object]] = {"netbox_dns_inventory": {}}

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "loggers": {"netbox_dns_inventory": {"handlers": ["console"], "level": "INFO"}},
}
