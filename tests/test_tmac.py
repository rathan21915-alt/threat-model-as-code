from pathlib import Path

import pytest

from tmac.cli import main
from tmac.model import ModelError, load
from tmac.report import markdown, mermaid
from tmac.stride import analyze

EX = Path(__file__).resolve().parents[1] / "examples" / "bookstore-checkout.yaml"


def cats(threats, target=None):
    return {t.category for t in threats if target is None or target in t.target}


def test_load_example():
    m = load(EX)
    assert len(m.elements) == 5 and len(m.flows) == 4


def test_unauthenticated_plaintext_webhook_flags_spoofing_and_disclosure():
    threats = analyze(load(EX))
    webhook = [t for t in threats if t.target == "Payment Provider Webhook -> Orders API"]
    assert {"Spoofing", "Information Disclosure", "Tampering", "Denial of Service"} <= cats(webhook)


def test_admin_without_rbac_is_elevation_of_privilege():
    assert "Elevation of Privilege" in cats(analyze(load(EX)), "Orders API")


def test_unencrypted_pii_datastore_flagged():
    t = [x for x in analyze(load(EX)) if x.target == "Orders DB"]
    assert any(x.category == "Information Disclosure" and x.severity == "high" for x in t)


def test_authenticated_tls_flow_has_no_spoofing():
    threats = analyze(load(EX))
    assert not [t for t in threats if t.target == "Customer Browser -> Storefront Web App" and t.category == "Spoofing"]


def test_invalid_reference_rejected(tmp_path):
    bad = tmp_path / "m.yaml"
    bad.write_text("elements:\n  - {id: a, name: A, type: process}\nflows:\n  - {id: F1, source: a, target: zzz}\n")
    with pytest.raises(ModelError):
        load(bad)


def test_invalid_type_rejected(tmp_path):
    bad = tmp_path / "m.yaml"
    bad.write_text("elements:\n  - {id: a, name: A, type: robot}\n")
    with pytest.raises(ModelError):
        load(bad)


def test_report_contains_mermaid_and_table():
    m = load(EX)
    md = markdown(m, analyze(m))
    assert "```mermaid" in md and "| ID | Category |" in md
    assert "subgraph internet" in mermaid(m)


def test_cli_fail_on_high(tmp_path):
    assert main([str(EX), "-o", str(tmp_path / "tm.md"), "--fail-on-high"]) == 1
    assert main([str(tmp_path / "missing.yaml")]) == 2
