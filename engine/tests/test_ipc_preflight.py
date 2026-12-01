from pathlib import Path

from boundaryx.domain.enums import JobStatus, MatcherType, ScopeRuleType
from boundaryx.domain.models import Program, ScopeRule
from boundaryx.ipc.dispatcher import CommandDispatcher
from boundaryx.ipc.protocol import IPCRequest
from boundaryx.storage.database import Database
from boundaryx.storage.migrations import MigrationRunner
from boundaryx.storage.repositories import (
    AssetRepository,
    AuditRepository,
    FindingRepository,
    JobRepository,
    ProgramRepository,
    ScopeRuleRepository,
    SettingsRepository,
)


def build_dispatcher(tmp_path):
    db = Database(Path(tmp_path) / "preflight.db")
    migrations = Path(__file__).resolve().parent.parent / "migrations"
    MigrationRunner(db, migrations).run_pending_migrations()
    repos = {
        "program": ProgramRepository(db),
        "scope": ScopeRuleRepository(db),
        "asset": AssetRepository(db),
        "job": JobRepository(db),
        "finding": FindingRepository(db),
        "settings": SettingsRepository(db),
        "audit": AuditRepository(db),
    }
    dispatcher = CommandDispatcher(
        program_repo=repos["program"],
        scope_repo=repos["scope"],
        asset_repo=repos["asset"],
        job_repo=repos["job"],
        finding_repo=repos["finding"],
        settings_repo=repos["settings"],
        audit_repo=repos["audit"],
    )
    return db, repos, dispatcher


def dispatch(dispatcher, payload):
    return dispatcher.dispatch(IPCRequest(
        request_id="preflight-test",
        command="jobs.preflight",
        payload=payload,
    ))


def test_scope_preflight_persists_job_and_denies_out_of_scope_without_network(tmp_path):
    db, repos, dispatcher = build_dispatcher(tmp_path)
    try:
        program = repos["program"].create(Program(name="Authorized Test"))
        repos["scope"].create(ScopeRule(
            program_id=program.id,
            rule_type=ScopeRuleType.INCLUDE,
            matcher_type=MatcherType.DOMAIN,
            pattern="example.com",
            wildcard=True,
        ))
        response = dispatch(dispatcher, {
            "program_id": program.id,
            "targets": ["api.example.com", "evil.invalid", "api.example.com"],
        })
        assert response.success is True
        job = response.data
        assert job["job_type"] == "scope_preflight"
        assert job["status"] == JobStatus.COMPLETED.value
        assert job["summary_json"] == {
            "mode": "no_network_scope_preflight",
            "targets_checked": 2,
            "in_scope_count": 1,
            "out_of_scope_count": 1,
            "network_requests": 0,
            "tools_launched": 0,
        }
        events = repos["job"].list_events(job["id"])
        assert [event.event_type for event in events] == [
            "PREFLIGHT_STARTED", "SCOPE_DENIAL", "PREFLIGHT_FINISHED"
        ]
        assert repos["asset"].list_by_program(program.id) == []
    finally:
        db.close()


def test_scope_preflight_fails_closed_when_no_targets_are_in_scope(tmp_path):
    db, repos, dispatcher = build_dispatcher(tmp_path)
    try:
        program = repos["program"].create(Program(name="Empty Scope"))
        repos["scope"].create(ScopeRule(
            program_id=program.id,
            rule_type=ScopeRuleType.INCLUDE,
            matcher_type=MatcherType.DOMAIN,
            pattern="example.com",
            wildcard=True,
        ))
        response = dispatch(dispatcher, {
            "program_id": program.id,
            "targets": ["outside.invalid"],
        })
        assert response.success is True
        assert response.data["status"] == JobStatus.FAILED.value
        assert response.data["error_code"] == "NO_IN_SCOPE_TARGETS"
        assert response.data["summary_json"]["network_requests"] == 0
        assert repos["job"].list_events(response.data["id"])[-1].event_type == "PREFLIGHT_DENIED"
    finally:
        db.close()


def test_scope_preflight_rejects_invalid_or_unknown_program_input(tmp_path):
    db, repos, dispatcher = build_dispatcher(tmp_path)
    try:
        missing_program = dispatch(dispatcher, {"program_id": "missing", "targets": ["example.com"]})
        assert missing_program.success is False
        assert missing_program.error["code"] == "NOT_FOUND"

        program = repos["program"].create(Program(name="Validation"))
        too_many = dispatch(dispatcher, {
            "program_id": program.id,
            "targets": [f"host-{i}.example.com" for i in range(101)],
        })
        assert too_many.success is False
        assert too_many.error["code"] == "INVALID_ARGUMENTS"

        control_char = dispatch(dispatcher, {
            "program_id": program.id,
            "targets": ["example.com\nmalicious"],
        })
        assert control_char.success is False
        assert control_char.error["code"] == "INVALID_ARGUMENTS"
    finally:
        db.close()



def test_database_backup_ipc_creates_verified_non_overwriting_backup(tmp_path):
    db, repos, dispatcher = build_dispatcher(tmp_path)
    try:
        dispatcher.database = db
        response = dispatcher.dispatch(IPCRequest(
            request_id="backup-test",
            command="database.backup",
            payload={},
        ))
        assert response.success is True
        backup = response.data
        assert backup["integrity"] == "ok"
        assert backup["encrypted"] is False
        assert backup["size_bytes"] > 0
        backup_path = Path(backup["path"])
        assert backup_path.parent == db.db_path.parent / "backups"
        assert backup_path.exists()
        # The backup contains the same schema and is independently readable.
        from boundaryx.storage.database import Database
        copied = Database(backup_path)
        try:
            assert copied.conn.execute("SELECT count(*) FROM sqlite_master").fetchone()[0] > 0
        finally:
            copied.close()
    finally:
        db.close()


def test_database_backup_ipc_is_unavailable_without_engine_database(tmp_path):
    db, repos, dispatcher = build_dispatcher(tmp_path)
    try:
        dispatcher.database = None
        response = dispatcher.dispatch(IPCRequest(
            request_id="backup-unavailable-test",
            command="database.backup",
            payload={},
        ))
        assert response.success is False
        assert response.error["code"] == "UNAVAILABLE"
    finally:
        db.close()
