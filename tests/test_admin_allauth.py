import os
import subprocess
import sys
from pathlib import Path

from allauth.account.models import EmailAddress, EmailConfirmation
from allauth.mfa.models import Authenticator
from allauth.socialaccount.models import SocialAccount, SocialApp, SocialToken
from django.contrib import admin

MODELS = (EmailAddress, EmailConfirmation, SocialToken, SocialApp, SocialAccount, Authenticator)
HIDDEN_MODELS = {EmailAddress, EmailConfirmation, SocialToken, SocialAccount, Authenticator}
KEPT_MODELS = {SocialApp}


def model_label(model):
    return model._meta.label


def assert_allauth_admin_registration(registration):
    assert all(not registration[model_label(model)] for model in HIDDEN_MODELS)
    assert all(registration[model_label(model)] for model in KEPT_MODELS)


def test_only_the_useful_allauth_models_are_registered_with_the_default_admin():
    registration = {model_label(model): admin.site.is_registered(model) for model in MODELS}

    assert_allauth_admin_registration(registration)


def test_the_admin_is_the_same_when_the_package_comes_before_django_admin():
    code = """
import django

django.setup()
from django.contrib import admin

from tests.test_admin_allauth import MODELS

for model in MODELS:
    print(f"{model._meta.label}={admin.site.is_registered(model)}")
"""
    env = {
        **os.environ,
        "DJANGO_SETTINGS_MODULE": "tests.testapp.settings_entra_before_admin",
    }

    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        check=False,
        cwd=Path(__file__).parents[1],
        env=env,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    registration = dict(
        (name, registered == "True")
        for name, registered in (line.split("=") for line in result.stdout.splitlines())
    )
    assert_allauth_admin_registration(registration)
