from pathlib import Path
import tempfile
import uuid

import pytest

from nextrace.domain.models import Program
from nextrace.standards.catalog import CATALOG
from nextrace.standards.repository import StandardsChecklistRepository, StandardsValidationError
from nextrace.storage.database import Database
from nextrace.storage.migrations import MigrationRunner
from nextrace.storage.repositories import ProgramRepository


@pytest.fixture
def store():
    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "standards.db")
        runner = MigrationRunner(db, Path(__file__).resolve().parents[1] / "migrations")
        assert runner.run_pending_migrations() == [1, 2]
        try:
            yield db, StandardsChecklistRepository(db)
        finally:
            db.close()


def make_program(db, name):
    program = Program(name=name)
    ProgramRepository(db).create(program)
    return program


def insert_evidence(db, program_id, evidence_id):
    db.conn.execute(
        """INSERT INTO evidence(id,program_id,evidence_type,title,content_ref,content_sha256,size_bytes,created_at)
        VALUES(?,?,'manual','test','local',?,0,'now')""",
        (evidence_id, program_id, "0" * 64),
    )


def insert_finding(db, program_id, finding_id):
    db.conn.execute(
        """INSERT INTO findings(id,program_id,title,category,created_at,updated_at)
        VALUES(?,?,'test finding','manual','now','now')""", (finding_id, program_id))


def test_catalog_is_curated_and_versioned():
    assert CATALOG
    assert any(v["standard"] == "OWASP WSTG" for v in CATALOG.values())
    assert any(v["standard"] == "OWASP ASVS" for v in CATALOG.values())
    assert all(v["version"] and v["url"].startswith("https://") for v in CATALOG.values())


def test_migration_persists_items_and_is_idempotent(store):
    db, repo = store
    program = make_program(db, "one")
    item = repo.add_control(program.id, "WSTG-v42-ATHN-01")
    assert item["coverage"] == "untested"
    assert repo.add_control(program.id, "WSTG-v42-ATHN-01")["id"] == item["id"]
    assert MigrationRunner(db, Path(__file__).resolve().parents[1] / "migrations").run_pending_migrations() == []
    assert repo.list_by_program(program.id)[0]["control_id"] == "WSTG-v42-ATHN-01"


def test_coverage_requires_persisted_link_and_status_is_not_coverage(store):
    db, repo = store
    program = make_program(db, "one")
    item = repo.add_control(program.id, "ASVS-5.0.0-V1.1.1")
    repo.set_status(program.id, item["id"], "tested", "manual claim is not evidence")
    assert repo.get_item(program.id, item["id"])["coverage"] == "tested-but-uncovered"
    evidence_id = str(uuid.uuid4())
    insert_evidence(db, program.id, evidence_id)
    repo.link_evidence(program.id, item["id"], evidence_id)
    assert repo.get_item(program.id, item["id"])["coverage"] == "covered"
    assert repo.coverage_summary(program.id) == {"untested": 0, "tested-but-uncovered": 0, "covered": 1, "total": 1}


def test_finding_link_covers_and_invalid_or_cross_project_ids_rejected(store):
    db, repo = store
    first, second = make_program(db, "first"), make_program(db, "second")
    item = repo.add_control(first.id, "WSTG-v42-ATHZ-01")
    with pytest.raises(StandardsValidationError):
        repo.add_control(first.id, "WSTG-not-a-real-control")
    with pytest.raises(StandardsValidationError):
        repo.link_evidence(first.id, item["id"], "missing-evidence")
    evidence_id = str(uuid.uuid4())
    insert_evidence(db, second.id, evidence_id)
    with pytest.raises(StandardsValidationError):
        repo.link_evidence(first.id, item["id"], evidence_id)
    with pytest.raises(StandardsValidationError):
        repo.set_status(second.id, item["id"], "tested")
    with pytest.raises(StandardsValidationError):
        repo.set_status(first.id, item["id"], "complete")
    finding_id = str(uuid.uuid4())
    insert_finding(db, first.id, finding_id)
    repo.link_finding(first.id, item["id"], finding_id)
    assert repo.get_item(first.id, item["id"])["coverage"] == "covered"
    assert repo.get_item(first.id, item["id"])["finding_ids"] == [finding_id]
