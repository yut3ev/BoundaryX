import pytest

from boundaryx.adapters.ffuf import FfufAdapter
from boundaryx.adapters.katana import KatanaAdapter
from boundaryx.adapters.nuclei import NucleiAdapter


def test_katana_builds_bounded_crawl_argv_and_parses_endpoints():
    adapter = KatanaAdapter(custom_path="/fake/katana")
    argv = adapter.build_argv(["https://example.com"], {"depth": 2, "rate_limit": 2})
    assert argv[0] == "/fake/katana"
    assert "-jsonl" in argv and "-depth" in argv and "-retry" in argv
    parsed = adapter.parse_output('{"url":"https://example.com/api"}', "")
    assert parsed[0]["asset_type"] == "url"
    assert parsed[0]["value"] == "https://example.com/api"


def test_katana_rejects_unbounded_options_and_bad_targets():
    adapter = KatanaAdapter(custom_path="/fake/katana")
    with pytest.raises(ValueError):
        adapter.build_argv(["https://example.com"], {"depth": 99})
    with pytest.raises(ValueError):
        adapter.build_argv(["https://user:pass@example.com"], {})


def test_nuclei_requires_explicit_template_ids_and_normalizes_candidates():
    adapter = NucleiAdapter(custom_path="/fake/nuclei")
    with pytest.raises(ValueError):
        adapter.build_argv(["https://example.com"], {})
    argv = adapter.build_argv(["https://example.com"], {"template_ids": ["ssl-dns-names"], "rate_limit": 1})
    assert "-id" in argv and "ssl-dns-names" in argv
    parsed = adapter.parse_output('{"template-id":"ssl-dns-names","matched-at":"https://example.com","info":{"name":"TLS finding","severity":"info"}}', "")
    assert len(parsed) == 1
    assert parsed[0]["finding_candidate"] is True
    assert parsed[0]["evidence_type"] == "scanner_match_requires_review"


def test_ffuf_requires_small_wordlist_and_single_target(tmp_path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\napi\n", encoding="utf-8")
    adapter = FfufAdapter(custom_path="/fake/ffuf")
    argv = adapter.build_argv(["https://example.com"], {"wordlist_path": str(wordlist), "rate_limit": 1})
    assert "-w" in argv and "-rate" in argv and "-maxtime" in argv
    with pytest.raises(ValueError):
        adapter.build_argv(["https://example.com", "https://api.example.com"], {"wordlist_path": str(wordlist)})
