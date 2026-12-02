import hashlib
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from nextrace.adapters.base import ToolAdapter
from nextrace.domain.enums import FindingStatus, JobStatus, JobType, MatcherType, ScopeRuleType
from nextrace.domain.models import Job, Program, ScopeRule
from nextrace.jobs.orchestrator import JobOrchestrator, RateLimiter
from nextrace.storage.database import Database
from nextrace.storage.migrations import MigrationRunner
from nextrace.storage.repositories import (
    AssetRepository,
    EvidenceRepository,
    FindingRepository,
    JobRepository,
    ProgramRepository,
    ScopeRuleRepository,
)


class MockSubprocessAdapter(ToolAdapter):
    """Fake adapter that echoes back discovered subdomains using Python."""

    def __init__(self):
        super().__init__("python")

    def version(self) -> str:
        return "1.0.0"

    def capabilities(self) -> Dict[str, Any]:
        return {"name": "MockTool", "supports_cancellation": True, "network_activity": "local_test"}

    def validate_config(self, config: Dict[str, Any]) -> None:
        if config.get("invalid"):
            raise ValueError("invalid mock adapter configuration")

    def build_argv(self, targets: List[str], config: Dict[str, Any]) -> List[str]:
        script = 'import json; print(json.dumps({"host": "api.example.com", "source": "mock"})); print(json.dumps({"host": "app.example.com", "source": "mock"}))'
        return [sys.executable, "-c", script]

    def parse_output(self, stdout: str, stderr: str) -> List[Dict[str, Any]]:
        import json
        res = []
        for line in stdout.splitlines():
            if line.strip():
                data = json.loads(line)
                res.append({"asset_type": "subdomain", "value": data["host"], "source": data["source"]})
        return res


def test_rate_limiter_acquires():
    limiter = RateLimiter(requests_per_second=20.0)
    limiter.acquire()
    assert True


def test_job_orchestrator_scope_enforcement_and_execution():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "jobs_test.db")
        try:
            migrations_dir = Path(__file__).resolve().parent.parent / "migrations"
            MigrationRunner(db, migrations_dir).run_pending_migrations()

            job_repo = JobRepository(db)
            scope_repo = ScopeRuleRepository(db)
            asset_repo = AssetRepository(db)
            prog_repo = ProgramRepository(db)

            # Create in-scope rule
            prog_id = "prog-1"
            prog_repo.create(Program(id=prog_id, name="Test Program"))
            scope_repo.create(
                ScopeRule(
                    program_id=prog_id,
                    rule_type=ScopeRuleType.INCLUDE,
                    matcher_type=MatcherType.DOMAIN,
                    pattern="example.com",
                    wildcard=True,
                )
            )

            orchestrator = JobOrchestrator(job_repo, scope_repo, asset_repo)

            job = Job(
                program_id=prog_id,
                job_type=JobType.SUBDOMAIN_DISCOVERY,
            )
            job_repo.create(job)

            adapter = MockSubprocessAdapter()
            # Targets: 1 in scope, 1 out of scope
            targets = ["example.com", "evil-attacker.com"]
            status = orchestrator.run_adapter_job_sync(job, adapter, targets)

            assert status == JobStatus.COMPLETED

            # Verify assets were registered
            assets = asset_repo.list_by_program(prog_id)
            assert len(assets) == 2
            values = [a.display_value for a in assets]
            assert "api.example.com" in values
            assert "app.example.com" in values

            # Verify events
            events = job_repo.list_events(job.id)
            event_types = [e.event_type for e in events]
            assert "SCOPE_VALIDATION" in event_types
            assert "SCOPE_DENIAL" in event_types
            assert "JOB_FINISHED" in event_types

            # Invalid adapter configuration must fail before the external process starts.
            invalid_job = Job(
                program_id=prog_id,
                job_type=JobType.SUBDOMAIN_DISCOVERY,
                config_json={"invalid": True},
            )
            job_repo.create(invalid_job)
            invalid_status = orchestrator.run_adapter_job_sync(
                invalid_job, adapter, ["example.com"]
            )
            assert invalid_status == JobStatus.FAILED
            invalid_events = job_repo.list_events(invalid_job.id)
            assert any(event.event_type == "JOB_FAILED" for event in invalid_events)

            invalid_timeout_job = Job(
                program_id=prog_id,
                job_type=JobType.SUBDOMAIN_DISCOVERY,
                config_json={"timeout": 0},
            )
            job_repo.create(invalid_timeout_job)
            timeout_status = orchestrator.run_adapter_job_sync(
                invalid_timeout_job, adapter, ["example.com"]
            )
            assert timeout_status == JobStatus.FAILED
            timeout_events = job_repo.list_events(invalid_timeout_job.id)
            assert any(event.event_type == "JOB_FAILED" for event in timeout_events)
        finally:
            db.close()


def test_passive_osint_observation_records_provider_and_rejects_out_of_scope_result():
    class MockPassiveAdapter(MockSubprocessAdapter):
        def capabilities(self) -> Dict[str, Any]:
            return {"name": "MockPassiveCollector", "supports_cancellation": True,
                    "network_activity": "passive_provider_dependent"}

        def parse_output(self, stdout: str, stderr: str) -> List[Dict[str, Any]]:
            return [
                {"asset_type": "subdomain", "value": "api.example.com", "source": "fixture-ct", "input": "example.com"},
                {"asset_type": "subdomain", "value": "outside.attacker.test", "source": "fixture-ct", "input": "example.com"},
            ]

    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "osint_provenance_test.db")
        try:
            MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
            job_repo = JobRepository(db)
            scope_repo = ScopeRuleRepository(db)
            asset_repo = AssetRepository(db)
            program_repo = ProgramRepository(db)
            program_id = "osint-provenance-program"
            program_repo.create(Program(id=program_id, name="OSINT provenance test"))
            scope_repo.create(ScopeRule(
                program_id=program_id,
                rule_type=ScopeRuleType.INCLUDE,
                matcher_type=MatcherType.DOMAIN,
                pattern="example.com",
                wildcard=True,
            ))
            job = Job(program_id=program_id, job_type=JobType.SUBDOMAIN_DISCOVERY)
            job_repo.create(job)

            status = JobOrchestrator(job_repo, scope_repo, asset_repo).run_adapter_job_sync(
                job, MockPassiveAdapter(), ["example.com"]
            )

            assert status == JobStatus.COMPLETED
            assets = asset_repo.list_by_program(program_id)
            assert [asset.display_value for asset in assets] == ["api.example.com"]
            observations = asset_repo.list_observations(assets[0].id)
            assert len(observations) == 1
            observation = observations[0]
            assert observation.source_type == "osint"
            assert observation.source_name == "fixture-ct"
            assert observation.summary_json["collector_name"] == "MockPassiveCollector"
            assert observation.summary_json["input"] == "example.com"
            assert observation.job_id == job.id
            datetime.fromisoformat(observation.observed_at.replace("Z", "+00:00"))
            assert job_repo.get(job.id).summary_json["scope_rejected_count"] == 1
        finally:
            db.close()



def test_orchestrator_rejects_unsafe_concurrency_limits():
    import pytest

    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "concurrency_test.db")
        try:
            with pytest.raises(ValueError, match="max_concurrency"):
                JobOrchestrator(
                    JobRepository(db),
                    ScopeRuleRepository(db),
                    AssetRepository(db),
                    max_concurrency=0,
                )
        finally:
            db.close()


def test_orchestrator_blocks_active_network_adapter_without_egress_backend():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "egress_test.db")
        try:
            migrations_dir = Path(__file__).resolve().parent.parent / "migrations"
            MigrationRunner(db, migrations_dir).run_pending_migrations()
            job_repo = JobRepository(db)
            scope_repo = ScopeRuleRepository(db)
            asset_repo = AssetRepository(db)
            prog_repo = ProgramRepository(db)
            prog_id = "egress-prog"
            prog_repo.create(Program(id=prog_id, name="Egress Test"))
            scope_repo.create(
                ScopeRule(
                    program_id=prog_id,
                    rule_type=ScopeRuleType.INCLUDE,
                    matcher_type=MatcherType.DOMAIN,
                    pattern="example.com",
                    wildcard=True,
                )
            )
            job = Job(program_id=prog_id, job_type=JobType.SUBDOMAIN_DISCOVERY)
            job_repo.create(job)
            adapter = MockSubprocessAdapter()
            adapter.capabilities = lambda: {
                "name": "MockActiveTool",
                "network_activity": "active_http",
            }

            status = JobOrchestrator(job_repo, scope_repo, asset_repo).run_adapter_job_sync(
                job, adapter, ["example.com"]
            )
            assert status == JobStatus.FAILED
            events = job_repo.list_events(job.id)
            assert any(event.event_type == "EGRESS_BLOCKED" for event in events)
            assert asset_repo.list_by_program(prog_id) == []
        finally:
            db.close()


def test_scanner_match_is_persisted_as_unverified_candidate():
    class MockScanner(MockSubprocessAdapter):
        def parse_output(self, stdout: str, stderr: str) -> List[Dict[str, Any]]:
            return [{
                "asset_type": "url",
                "value": "https://example.com/admin",
                "finding_candidate": True,
                "template_id": "demo-check",
                "title": "Demo match",
                "severity": "medium",
                "confidence": "medium",
            }, {
                "asset_type": "url",
                "value": "https://outside.example.net/admin",
                "finding_candidate": True,
                "template_id": "out-of-scope-check",
                "title": "Must not persist",
                "severity": "high",
                "confidence": "high",
            }]

    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "candidate_test.db")
        try:
            MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
            job_repo, scope_repo, asset_repo = JobRepository(db), ScopeRuleRepository(db), AssetRepository(db)
            finding_repo, program_repo = FindingRepository(db), ProgramRepository(db)
            evidence_repo = EvidenceRepository(db)
            program_id = "candidate-prog"
            program_repo.create(Program(id=program_id, name="Candidate Test"))
            scope_repo.create(ScopeRule(program_id=program_id, rule_type=ScopeRuleType.INCLUDE,
                                        matcher_type=MatcherType.DOMAIN, pattern="example.com", wildcard=True))
            job = Job(program_id=program_id, job_type=JobType.TEMPLATE_SCAN)
            job_repo.create(job)
            status = JobOrchestrator(job_repo, scope_repo, asset_repo, finding_repo=finding_repo, evidence_repo=evidence_repo).run_adapter_job_sync(
                job, MockScanner(), ["example.com"]
            )
            assert status == JobStatus.COMPLETED
            assert job_repo.get(job.id).summary_json["scope_rejected_count"] == 1
            assert len(asset_repo.list_by_program(program_id)) == 1
            findings = finding_repo.list_by_program(program_id)
            assert len(findings) == 1
            assert findings[0].status == FindingStatus.NEEDS_REVIEW
            assert len(findings[0].evidence_ids) == 1
            evidence_id = findings[0].evidence_ids[0]
            evidence_path = Path(tmpdir) / "evidence" / f"{evidence_id}.txt"
            assert evidence_path.exists()
            assert "[stdout]" in evidence_path.read_text(encoding="utf-8")
            stored = evidence_path.read_text(encoding="utf-8")
            assert findings[0].evidence_ids == [evidence_id]
            assert hashlib.sha256(stored.encode("utf-8")).hexdigest() == evidence_repo.get(evidence_id).content_sha256

            redacted = evidence_repo.create_tool_output(
                program_id,
                job.id,
                "tool\nSECRET=leak",
                "Authorization: Bearer super-secret-value",
                "",
            )
            redacted_text = Path(redacted.content_ref).read_text(encoding="utf-8")
            assert "super-secret-value" not in redacted_text
            assert "SECRET=leak" not in redacted.title
            assert redacted.content_sha256 == hashlib.sha256(redacted_text.encode("utf-8")).hexdigest()

            second_status = JobOrchestrator(job_repo, scope_repo, asset_repo, finding_repo=finding_repo, evidence_repo=evidence_repo).run_adapter_job_sync(
                job, MockScanner(), ["example.com"]
            )
            assert second_status == JobStatus.COMPLETED
            assert len(finding_repo.list_by_program(program_id)) == 1
        finally:
            db.close()
