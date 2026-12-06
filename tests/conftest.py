from pathlib import Path

import pytest

from nightwatch.pipeline import Pipeline

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def pipeline(tmp_path):
    p = Pipeline(db_path=str(tmp_path / "test.db"), rules_dir=str(ROOT / "rules"),
                 playbooks_dir=str(ROOT / "playbooks"), providers=None)
    # offline: only the bundled local intel feed
    from nightwatch.enrichment.intel import LocalIntel
    p.enricher.providers = [LocalIntel()]
    yield p
    p.store.close()


@pytest.fixture(scope="session")
def simulated(tmp_path_factory):
    """One full simulation shared by the read-only tests (it takes ~1 s)."""
    from nightwatch.enrichment.intel import LocalIntel
    db = tmp_path_factory.mktemp("sim") / "sim.db"
    p = Pipeline(db_path=str(db), rules_dir=str(ROOT / "rules"), playbooks_dir=str(ROOT / "playbooks"),
                 providers=[LocalIntel()])
    summary = p.simulate(minutes=240, scenarios=["night_owl", "open_door", "glass_door", "black_ledger"], seed=42)
    return p, summary
