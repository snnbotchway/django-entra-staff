from .settings import *  # noqa: F403

INSTALLED_APPS = [
    "django_entra_staff",
    "django.contrib.admin.apps.AdminConfig",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "allauth",
    "allauth.account",
    "allauth.mfa",
    "allauth.headless",
    "allauth.socialaccount",
    "django_entra_staff.providers.microsoft",
    "tests.testapp",
]

ACCOUNT_EMAIL_CONFIRMATION_HMAC = False
