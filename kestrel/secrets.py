"""Credential handling.

Secrets live in the OS credential store (Windows Credential Manager on your
PC) via ``keyring``. Config files only hold secret *names*, e.g.
``misp-main/api_key``. Values are never logged and never sent to the LLM.
"""
from __future__ import annotations

import os
import re

import keyring
import keyring.errors

from kestrel.logs import register_secret

SERVICE = "kestrel"


class MissingSecret(Exception):
    def __init__(self, name: str):
        super().__init__(f"Secret '{name}' is not set. Run: kestrel secrets set {name}")
        self.name = name


def _env_name(name: str) -> str:
    return "KESTREL_SECRET_" + re.sub(r"[^A-Za-z0-9]", "_", name).upper()


class SecretStore:
    """Reads from the OS keyring. Environment variables
    ``KESTREL_SECRET_<NAME>`` override it, for tests and automation only."""

    def __init__(self, service: str = SERVICE, allow_env: bool = True):
        self.service = service
        self.allow_env = allow_env

    def get(self, name: str) -> str:
        value = os.environ.get(_env_name(name)) if self.allow_env else None
        if value is None:
            try:
                value = keyring.get_password(self.service, name)
            except keyring.errors.KeyringError:
                value = None
        if not value:
            raise MissingSecret(name)
        register_secret(value)
        return value

    def has(self, name: str) -> bool:
        try:
            self.get(name)
            return True
        except MissingSecret:
            return False

    def set(self, name: str, value: str) -> None:
        keyring.set_password(self.service, name, value)

    def delete(self, name: str) -> None:
        try:
            keyring.delete_password(self.service, name)
        except keyring.errors.PasswordDeleteError:
            pass
