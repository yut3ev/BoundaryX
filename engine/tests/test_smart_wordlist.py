import pytest

from nextrace.wordlists.local_generator import (
    MAX_FILE_BYTES,
    MAX_WORDS,
    WordlistInputError,
    generate_wordlist,
)


def test_extracts_and_deduplicates_local_routes_keys_and_js_calls(tmp_path):
    source = tmp_path / "app.js"
    source.write_text(
        '''
        const route = "/api/v2/users";
        fetch("/api/v2/users");
        const config = {"featureFlag": true, "page_size": 25};
        axios.get("/reports/export.csv");
        ''',
        encoding="utf-8",
    )
    words = generate_wordlist([source])
    assert {"api", "v2", "users", "featureflag", "page_size", "reports", "export.csv"} <= set(words)
    assert len(words) == len(set(words))


def test_scope_keeps_matching_absolute_urls_only(tmp_path):
    source = tmp_path / "urls.txt"
    source.write_text(
        "https://app.example.test/api/v1/items\nhttps://other.test/private/route\n",
        encoding="utf-8",
    )
    words = generate_wordlist([source], scope="example.test")
    assert {"api", "v1", "items"} <= set(words)
    assert "private" not in words and "route" not in words


def test_secret_literals_are_not_returned(tmp_path):
    source = tmp_path / "bundle.js"
    source.write_text(
        'fetch("/safe/path"); fetch("Bearer abcdefghijklmnopqrstuvwxyz"); '
        'const token = "eyJabcdefghijklm.abcdefghijklm"; '
        'const digest = "' + "a" * 40 + '"; const ordinary = "status";',
        encoding="utf-8",
    )
    words = generate_wordlist([source])
    assert {"safe", "path"} <= set(words)
    assert "status" not in words
    assert not any("bearer" in item or item.startswith("eyj") or item == "a" * 40 for item in words)


def test_rejects_network_url_and_oversized_file(tmp_path):
    with pytest.raises(WordlistInputError):
        generate_wordlist(["https://example.test/app.js"])
    source = tmp_path / "large.js"
    source.write_bytes(b"x" * (MAX_FILE_BYTES + 1))
    with pytest.raises(WordlistInputError):
        generate_wordlist([source])


def test_word_count_is_bounded(tmp_path):
    source = tmp_path / "many.js"
    source.write_text(" ".join(f"/candidate{i}" for i in range(MAX_WORDS + 100)), encoding="utf-8")
    words = generate_wordlist([source])
    assert len(words) <= MAX_WORDS
