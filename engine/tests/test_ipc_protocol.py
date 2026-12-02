import json
from pathlib import Path
import tempfile

import pytest

from nextrace.domain.enums import JobStatus, JobType
from nextrace.domain.models import Asset, AssetObservation, Finding, Job, Program
from nextrace.ipc.dispatcher import CommandDispatcher
from nextrace.ipc.protocol import (
    MAX_PAYLOAD_BYTES,
    IPCError,
    parse_ipc_line,
)
from nextrace.storage.database import Database
from nextrace.storage.migrations import MigrationRunner
from nextrace.storage.repositories import (
    AssetRepository,
    AuditRepository,
    FindingRepository,
    JobRepository,
    ProgramRepository,
    ScopeRuleRepository,
    SettingsRepository,
)


def test_ipc_protocol_parsing_and_oversized_rejection():
    # Valid line
    valid_line = '{"protocol_version":"1.0","request_id":"req-1","command":"ping","payload":{}}'
    req = parse_ipc_line(valid_line)
    assert req.request_id == "req-1"
    assert req.command == "ping"

    # Oversized payload rejection
    huge_data = "a" * (MAX_PAYLOAD_BYTES + 100)
    huge_line = f'{{"protocol_version":"1.0","request_id":"req-2","command":"ping","payload":{{"d":"{huge_data}"}}}}'
    with pytest.raises(IPCError, match="exceeded maximum allowed size"):
        parse_ipc_line(huge_line)


def test_ipc_dispatcher_execution():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "ipc_test.db")
        try:
            migrations_dir = Path(__file__).resolve().parent.parent / "migrations"
            MigrationRunner(db, migrations_dir).run_pending_migrations()

            dispatcher = CommandDispatcher(
                program_repo=ProgramRepository(db),
                scope_repo=ScopeRuleRepository(db),
                asset_repo=AssetRepository(db),
                job_repo=JobRepository(db),
                finding_repo=FindingRepository(db),
                settings_repo=SettingsRepository(db),
                audit_repo=AuditRepository(db),
            )

            # 1. Ping
            ping_req = parse_ipc_line('{"request_id":"1","command":"ping","payload":{}}')
            ping_resp = dispatcher.dispatch(ping_req)
            assert ping_resp.success is True
            assert ping_resp.data["pong"] is True

            # 2. Create program
            create_req = parse_ipc_line('{"request_id":"2","command":"programs.create","payload":{"name":"Test Program"}}')
            create_resp = dispatcher.dispatch(create_req)
            assert create_resp.success is True
            prog_id = create_resp.data["id"]

            # 3. Add scope rule
            scope_req = parse_ipc_line(
                f'{{"request_id":"3","command":"scope.create_rule","payload":{{"program_id":"{prog_id}","pattern":"example.com","wildcard":true}}}}'
            )
            scope_resp = dispatcher.dispatch(scope_req)
            assert scope_resp.success is True

            # 4. Evaluate scope
            eval_req = parse_ipc_line(
                f'{{"request_id":"4","command":"scope.evaluate","payload":{{"program_id":"{prog_id}","target":"https://sub.example.com/api"}}}}'
            )
            eval_resp = dispatcher.dispatch(eval_req)
            assert eval_resp.success is True
            assert eval_resp.data["is_in_scope"] is True

            # 5. Unknown command rejection
            bad_req = parse_ipc_line('{"request_id":"5","command":"arbitrary_command","payload":{}}')
            bad_resp = dispatcher.dispatch(bad_req)
            assert bad_resp.success is False
            assert bad_resp.error["code"] == "COMMAND_NOT_FOUND"
        finally:
            db.close()



def test_finding_status_update_requires_reason_and_evidence_for_verification(tmp_path: Path):
    db = Database(tmp_path / "finding-ipc.db")
    try:
        migrations_dir = Path(__file__).resolve().parent.parent / "migrations"
        MigrationRunner(db, migrations_dir).run_pending_migrations()
        programs = ProgramRepository(db)
        findings = FindingRepository(db)
        program = programs.create(Program(name="IPC finding test"))
        finding = findings.create(
            Finding(program_id=program.id, title="Candidate", category="authorization")
        )
        dispatcher = CommandDispatcher(
            program_repo=programs,
            scope_repo=ScopeRuleRepository(db),
            asset_repo=AssetRepository(db),
            job_repo=JobRepository(db),
            finding_repo=findings,
            settings_repo=SettingsRepository(db),
            audit_repo=AuditRepository(db),
        )

        verify_req = parse_ipc_line(
            json.dumps({
                "request_id": "verify",
                "command": "findings.update_status",
                "payload": {
                    "finding_id": finding.id,
                    "new_status": "verified",
                    "review_reason": "Reviewed manually",
                },
            })
        )
        verify_resp = dispatcher.dispatch(verify_req)
        assert verify_resp.success is False
        assert verify_resp.error["code"] == "EVIDENCE_REQUIRED"

        review_req = parse_ipc_line(
            __import__("json").dumps({
                "request_id": "review",
                "command": "findings.update_status",
                "payload": {
                    "finding_id": finding.id,
                    "new_status": "false_positive",
                    "review_reason": "Reproduced and ruled out",
                },
            })
        )
        review_resp = dispatcher.dispatch(review_req)
        assert review_resp.success is True
        assert review_resp.data["status"] == "false_positive"
        assert review_resp.data["review_reason"] == "Reproduced and ruled out"
    finally:
        db.close()


def test_ipc_jobs_cancel_marks_queued_job_cancelled(tmp_path: Path):
    db = Database(tmp_path / "cancel-ipc.db")
    try:
        MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
        programs = ProgramRepository(db)
        program = programs.create(Program(name="Cancel test"))
        jobs = JobRepository(db)
        dispatcher = CommandDispatcher(
            program_repo=programs,
            scope_repo=ScopeRuleRepository(db),
            asset_repo=AssetRepository(db),
            job_repo=jobs,
            finding_repo=FindingRepository(db),
            settings_repo=SettingsRepository(db),
            audit_repo=AuditRepository(db),
        )
        job = jobs.create(Job(program_id=program.id, job_type=JobType.SCOPE_PREFLIGHT, status=JobStatus.QUEUED))
        response = dispatcher.dispatch(parse_ipc_line(json.dumps({
            "request_id": "cancel-1",
            "command": "jobs.cancel",
            "payload": {"job_id": job.id},
        })))
        assert response.success is True
        assert response.data["status"] == JobStatus.CANCELLED.value
    finally:
        db.close()


def test_ipc_asset_observations_are_program_bound_and_decoded(tmp_path: Path):
    db = Database(tmp_path / "asset-observations-ipc.db")
    try:
        MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
        programs = ProgramRepository(db)
        program = programs.create(Program(name="Asset provenance"))
        other_program = programs.create(Program(name="Other program"))
        assets = AssetRepository(db)
        asset = assets.upsert(Asset(
            program_id=program.id,
            canonical_value="api.example.test",
            display_value="api.example.test",
        ))
        assets.add_observation(AssetObservation(
            asset_id=asset.id,
            source_type="osint",
            source_name="fixture-ct",
            summary_json={"collector_name": "MockSubfinder", "source": "fixture-ct"},
        ))
        dispatcher = CommandDispatcher(
            program_repo=programs,
            scope_repo=ScopeRuleRepository(db),
            asset_repo=assets,
            job_repo=JobRepository(db),
            finding_repo=FindingRepository(db),
            settings_repo=SettingsRepository(db),
            audit_repo=AuditRepository(db),
        )

        response = dispatcher.dispatch(parse_ipc_line(json.dumps({
            "request_id": "asset-observations",
            "command": "assets.observations",
            "payload": {"program_id": program.id, "asset_id": asset.id},
        })))
        assert response.success is True
        assert len(response.data) == 1
        assert response.data[0]["source_type"] == "osint"
        assert response.data[0]["source_name"] == "fixture-ct"
        assert response.data[0]["summary_json"]["collector_name"] == "MockSubfinder"
        assert response.data[0]["observed_at"]

        cross_program = dispatcher.dispatch(parse_ipc_line(json.dumps({
            "request_id": "asset-observations-cross-program",
            "command": "assets.observations",
            "payload": {"program_id": other_program.id, "asset_id": asset.id},
        })))
        assert cross_program.success is False
        assert cross_program.error["code"] == "NOT_FOUND"

        missing_asset = dispatcher.dispatch(parse_ipc_line(json.dumps({
            "request_id": "asset-observations-invalid",
            "command": "assets.observations",
            "payload": {"program_id": program.id},
        })))
        assert missing_asset.success is False
        assert missing_asset.error["code"] == "INVALID_ARGUMENTS"
    finally:
        db.close()
