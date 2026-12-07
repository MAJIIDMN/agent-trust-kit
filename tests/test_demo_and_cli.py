import pytest
from typer.testing import CliRunner

from agenteconomy.cli import app
from agenteconomy.demo import run_offline

pytestmark = pytest.mark.anyio


async def test_offline_demo_pays_with_x402_and_only_paid_feedback_counts():
    report = await run_offline()
    assert report.agents == {"honest-data": 0, "cheap-data": 1}
    assert len(report.purchases) == 4 and report.spent_usd == pytest.approx(0.004)
    assert [p["correct"] for p in report.purchases] == [True, True, False, False]
    sybil = [f for f in report.feedback if f["rater"] == "sybil"]
    assert sybil == [{"rater": "sybil", "seller": "cheap-data", "value": 100, "counted": "no"}]
    assert report.scores["honest-data"]["receipts"] > report.scores["cheap-data"]["receipts"]
    assert "## Trust scores" in report.markdown()


def test_cli_simulate_writes_the_table(tmp_path):
    out = tmp_path / "sim.md"
    result = CliRunner().invoke(
        app, ["simulate", "--seeds", "1", "--rounds", "5", "--sybils", "4", "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert "| none | naive |" in out.read_text()


def test_cli_live_demo_needs_keys(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for name in ("SELLER_KEY", "BUYER_KEY"):
        monkeypatch.delenv(name, raising=False)
    result = CliRunner().invoke(app, ["demo", "--live"])
    assert result.exit_code != 0 and "SELLER_KEY" in result.output
