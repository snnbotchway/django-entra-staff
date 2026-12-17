from . import settings as base_settings
from .settings import *  # noqa: F403  (this variant starts from the test App's settings)

INSTALLED_APPS = [
    "django_entra_staff",
    *[
        "django.contrib.admin.apps.AdminConfig" if app == "django.contrib.admin" else app
        for app in base_settings.INSTALLED_APPS
        if app != "django_entra_staff"
    ],
]

ACCOUNT_EMAIL_CONFIRMATION_HMAC = False
