"""Tests here run the command, which writes report files into the working directory: keep them in tmp."""

import pytest


@pytest.fixture(autouse=True)
def _isolated_working_directory(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path_factory.mktemp("cwd"))
