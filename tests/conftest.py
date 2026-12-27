"""Shared pytest fixtures for confcloak tests."""

from __future__ import annotations

import pytest

import confcloak.cli
from confcloak.crypto import FAST_TEST_KDF_PARAMS


@pytest.fixture(autouse=True)
def _fast_test_kdf(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(confcloak.cli, "DEFAULT_KDF_PARAMS", FAST_TEST_KDF_PARAMS)
