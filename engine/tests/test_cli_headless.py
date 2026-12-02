import json
from pathlib import Path

from nextrace.cli import main
from nextrace.domain.enums import MatcherType, ScopeRuleType
from nextrace.domain.models import Asset, Finding, Program, ScopeRule
from nextrace.storage.database import Database
from nextrace.storage.migrations import MigrationRunner
from nextrace.storage.repositories import AssetRepository, FindingRepository, ProgramRepository, ScopeRuleRepository


MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"


def make_db(path: Path) -> tuple[str, Database]:
    db = Database(path)
    MigrationRunner(db, MIGRATIONS).run_pending_migrations()
    program = Program(name="Test program")
    ProgramRepository(db).create(program)
    return program.id, db


def test_programs_command_returns_json_and_does_not_mutate_db(tmp_path, capsys):
    db_path = tmp_path / "test.db"
    _, db = make_db(db_path)
    db.close()
    before = db_path.read_bytes()

    assert main(["programs", "--db", str(db_path)]) == 0
    result = json.loads(capsys.readouterr().out)

    assert result["status"] == "ok"
    assert result["data"][0]["name"] == "Test program"
    assert db_path.read_bytes() == before


def test_assets_and_findings_are_program_scoped(tmp_path, capsys):
    db_path = tmp_path / "test.db"
    program_id, db = make_db(db_path)
    AssetRepository(db).upsert(Asset(program_id=program_id, canonical_value="example.test", display_value="example.test"))
    FindingRepository(db).create(Finding(program_id=program_id, title="Stored finding", category="test"))
    db.close()

    assert main(["--db", str(db_path), "assets", "--program-id", program_id]) == 0
    assert json.loads(capsys.readouterr().out)["data"][0]["canonical_value"] == "example.test"
    assert main(["findings", "--db", str(db_path), "--program-id", program_id]) == 0
    assert json.loads(capsys.readouterr().out)["data"][0]["title"] == "Stored finding"


def test_unknown_program_and_missing_database_have_clear_exit_codes(tmp_path, capsys):
    db_path = tmp_path / "test.db"
    program_id, db = make_db(db_path)
    db.close()

    assert main(["assets", "--db", str(db_path), "--program-id", "missing"]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "PROGRAM_NOT_FOUND"
    assert main(["programs", "--db", str(tmp_path / "absent.db")]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "DATABASE_UNAVAILABLE"
    assert program_id


def test_coverage_reads_persisted_checklist_summary(tmp_path, capsys):
    db_path = tmp_path / "test.db"
    program_id, db = make_db(db_path)
    from nextrace.standards.repository import StandardsChecklistRepository

    StandardsChecklistRepository(db).add_control(program_id, "WSTG-v42-INFO-01")
    db.close()

    assert main(["coverage", "--db", str(db_path), "--program-id", program_id]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "ok"
    assert result["data"]["summary"] == {"untested": 1, "tested-but-uncovered": 0, "covered": 0, "total": 1}


def test_cloud_candidates_and_wordlist_commands_are_scope_bound_and_offline(tmp_path, capsys):
    db_path = tmp_path / "test.db"
    program_id, db = make_db(db_path)
    ScopeRuleRepository(db).create(ScopeRule(
        program_id=program_id,
        rule_type=ScopeRuleType.INCLUDE,
        matcher_type=MatcherType.DOMAIN,
        pattern="example.test",
        wildcard=True,
    ))
    db.close()
    selected_file = tmp_path / "bundle.js"
    selected_file.write_text('fetch("/api/private");', encoding="utf-8")

    assert main(["cloud-candidates", "--db", str(db_path), "--program-id", program_id, "--domain", "example.test"]) == 0
    cloud = json.loads(capsys.readouterr().out)
    assert cloud["status"] == "ok"
    assert cloud["data"] and all(item["verified"] is False for item in cloud["data"])
    assert "no resource existence was checked" in cloud["notice"]

    assert main([
        "wordlist", "--db", str(db_path), "--program-id", program_id, "--domain", "example.test",
        "--files", str(selected_file),
    ]) == 0
    words = json.loads(capsys.readouterr().out)
    assert "private" in words["data"]
    assert "no URL was fetched" in words["notice"]

    assert main(["cloud-candidates", "--db", str(db_path), "--program-id", program_id, "--domain", "outside.invalid"]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "SCOPE_DENIED"

    assert main([
        "wordlist", "--db", str(db_path), "--program-id", program_id, "--domain", "example.test",
        "--files", "https://example.test/bundle.js",
    ]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "INVALID_INPUT"
