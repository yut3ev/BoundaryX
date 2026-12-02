from pathlib import Path

from nextrace.domain.enums import MatcherType, ScopeRuleType
from nextrace.domain.models import Finding, Program, ScopeRule
from nextrace.ipc.dispatcher import CommandDispatcher
from nextrace.ipc.protocol import IPCRequest
from nextrace.storage.database import Database
from nextrace.storage.migrations import MigrationRunner
from nextrace.storage.repositories import (
    AssetRepository,
    AuditRepository,
    EvidenceRepository,
    FindingRepository,
    JobRepository,
    ProgramRepository,
    ScopeRuleRepository,
    SettingsRepository,
)


MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"


def make_dispatcher(tmp_path):
    db = Database(tmp_path / "ipc-features.db")
    MigrationRunner(db, MIGRATIONS).run_pending_migrations()
    programs = ProgramRepository(db)
    scopes = ScopeRuleRepository(db)
    findings = FindingRepository(db)
    evidence = EvidenceRepository(db)
    dispatcher = CommandDispatcher(
        program_repo=programs,
        scope_repo=scopes,
        asset_repo=AssetRepository(db),
        job_repo=JobRepository(db),
        finding_repo=findings,
        settings_repo=SettingsRepository(db),
        audit_repo=AuditRepository(db),
        database=db,
        evidence_repo=evidence,
    )
    return db, programs, scopes, findings, evidence, dispatcher


def send(dispatcher, command, payload):
    return dispatcher.dispatch(IPCRequest(request_id="test", command=command, payload=payload))


def test_checklist_links_are_program_bound_and_coverage_is_evidence_derived(tmp_path):
    db, programs, _, findings, evidence, dispatcher = make_dispatcher(tmp_path)
    try:
        first = programs.create(Program(name="First"))
        second = programs.create(Program(name="Second"))
        finding = findings.create(Finding(program_id=first.id, title="SQL injection", category="sqli"))
        item = send(dispatcher, "standards.list", {"program_id": first.id}).data["items"][0]
        ev = evidence.create_tool_output(first.id, "test-job", "fixture", "safe evidence", "")
        listed_evidence = send(dispatcher, "evidence.list", {"program_id": first.id})
        assert listed_evidence.success is True
        assert [row["id"] for row in listed_evidence.data] == [ev.id]
        listed_findings = send(dispatcher, "findings.list", {"program_id": first.id})
        assert listed_findings.success is True
        assert listed_findings.data[0]["taxonomy"]["cwe"][0]["id"] == "CWE-89"

        linked_finding = send(dispatcher, "standards.link_finding", {
            "program_id": first.id, "item_id": item["id"], "finding_id": finding.id,
        })
        assert linked_finding.success is True
        linked_evidence = send(dispatcher, "standards.link_evidence", {
            "program_id": first.id, "item_id": item["id"], "evidence_id": ev.id,
        })
        assert linked_evidence.success is True
        assert linked_evidence.data["coverage"] == "covered"
        assert finding.id in linked_evidence.data["finding_ids"]
        assert ev.id in linked_evidence.data["evidence_ids"]

        cross_program = send(dispatcher, "standards.link_finding", {
            "program_id": second.id, "item_id": item["id"], "finding_id": finding.id,
        })
        assert cross_program.success is False

        status_item = send(dispatcher, "standards.list", {"program_id": second.id}).data["items"][0]
        changed = send(dispatcher, "standards.set_status", {
            "program_id": second.id, "item_id": status_item["id"], "status": "tested", "note": "Executed manually",
        })
        assert changed.success is True
        assert changed.data["coverage"] == "tested-but-uncovered"
        summary = send(dispatcher, "standards.list", {"program_id": second.id}).data["summary"]
        assert summary["tested-but-uncovered"] == 1
    finally:
        db.close()


def test_cloud_and_wordlist_ipc_are_scope_bound_and_local_only(tmp_path):
    db, programs, scopes, _, _, dispatcher = make_dispatcher(tmp_path)
    try:
        program = programs.create(Program(name="Scoped"))
        scopes.create(ScopeRule(
            program_id=program.id,
            rule_type=ScopeRuleType.INCLUDE,
            matcher_type=MatcherType.DOMAIN,
            pattern="example.test",
            wildcard=True,
        ))
        cloud = send(dispatcher, "cloud.candidates", {"program_id": program.id, "domain": "example.test"})
        assert cloud.success is True
        assert cloud.data and all(item["status"] == "candidate" and item["verified"] is False for item in cloud.data)

        denied_cloud = send(dispatcher, "cloud.candidates", {"program_id": program.id, "domain": "outside.invalid"})
        assert denied_cloud.success is False
        assert denied_cloud.error["code"] == "SCOPE_DENIED"

        wordlist = send(dispatcher, "wordlists.generate", {
            "program_id": program.id,
            "domain": "example.test",
            "files": [{"name": "app.js", "content": 'fetch("/api/private"); const k = "profile";'}],
        })
        assert wordlist.success is True
        assert wordlist.data["network_used"] is False
        assert "private" in wordlist.data["words"]

        denied_words = send(dispatcher, "wordlists.generate", {
            "program_id": program.id,
            "domain": "outside.invalid",
            "files": [{"name": "app.js", "content": "fetch('/api')"}],
        })
        assert denied_words.success is False
        assert denied_words.error["code"] == "SCOPE_DENIED"

        oversized = send(dispatcher, "wordlists.generate", {
            "program_id": program.id,
            "domain": "example.test",
            "files": [{"name": "big.js", "content": "x" * (512 * 1024 + 1)}],
        })
        assert oversized.success is False
    finally:
        db.close()
