import pytest

from c_thru_pane import agents


@pytest.fixture(autouse=True)
def _no_real_model_listing(monkeypatch):
    """`agy models` is a real 4 s subprocess when Antigravity is installed; tests that need it bring their own."""
    monkeypatch.setattr(agents, "_model_cache", {("antigravity", ""): (float("inf"), None, [])})
