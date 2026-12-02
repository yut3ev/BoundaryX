import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from nextrace.domain.enums import FindingStatus, JobStatus, JobType, MatcherType, ScopeRuleType
from nextrace.domain.models import Job, JobEvent, Program, ScopeRule
from nextrace.ipc.protocol import IPCError, IPCRequest, IPCResponse
from nextrace.jobs.orchestrator import JobOrchestrator
from nextrace.planning.test_planner import TestPlanner, planned_test_to_dict
from nextrace.scope.guard import ScopeGuard
from nextrace.storage.database import Database
from nextrace.standards.repository import StandardsChecklistRepository, StandardsValidationError
from nextrace.findings.taxonomy import finding_taxonomy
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

logger = logging.getLogger("nextrace.ipc.dispatcher")


class CommandDispatcher:
    """
    Allowlisted command dispatcher routing IPC messages safely.
    Strictly forbids arbitrary shell execution or untrusted paths.
    """

    def __init__(
        self,
        program_repo: ProgramRepository,
        scope_repo: ScopeRuleRepository,
        asset_repo: AssetRepository,
        job_repo: JobRepository,
        finding_repo: FindingRepository,
        settings_repo: SettingsRepository,
        audit_repo: AuditRepository,
        event_sink: Optional[Callable[[Dict[str, Any]], None]] = None,
        database: Optional[Database] = None,
        evidence_repo: Optional[EvidenceRepository] = None,
    ):
        self.program_repo = program_repo
        self.scope_repo = scope_repo
        self.asset_repo = asset_repo
        self.job_repo = job_repo
        self.finding_repo = finding_repo
        self.settings_repo = settings_repo
        self.audit_repo = audit_repo
        self.event_sink = event_sink
        self.database = database
        self.evidence_repo = evidence_repo
        self._orchestrator = JobOrchestrator(
            self.job_repo,
            self.scope_repo,
            self.asset_repo,
            finding_repo=self.finding_repo,
            evidence_repo=self.evidence_repo,
            event_sink=self.event_sink,
        )
        self._job_threads: Dict[str, threading.Thread] = {}
        self._job_threads_lock = threading.Lock()

        self._handlers: Dict[str, Callable[[Dict[str, Any]], Any]] = {
            "ping": self._cmd_ping,
            "system.ping": self._cmd_ping,
            "tools.registry": self._cmd_tools_registry,
            "programs.list": self._cmd_programs_list,
            "programs.get": self._cmd_programs_get,
            "programs.create": self._cmd_programs_create,
            "scope.list": self._cmd_scope_list,
            "scope.create_rule": self._cmd_scope_create_rule,
            "scope.delete_rule": self._cmd_scope_delete_rule,
            "scope.evaluate": self._cmd_scope_evaluate,
            "assets.list": self._cmd_assets_list,
            "assets.observations": self._cmd_assets_observations,
            "planner.plan": self._cmd_planner_plan,
            "jobs.list": self._cmd_jobs_list,
            "jobs.preflight": self._cmd_jobs_preflight,
            "jobs.run": self._cmd_jobs_run,
            "jobs.cancel": self._cmd_jobs_cancel,
            "jobs.resume": self._cmd_jobs_resume,
            "database.backup": self._cmd_database_backup,
            "jobs.get": self._cmd_jobs_get,
            "jobs.list_events": self._cmd_jobs_list_events,
            "findings.list": self._cmd_findings_list,
            "findings.get": self._cmd_findings_get,
            "findings.update_status": self._cmd_findings_update_status,
            "evidence.list": self._cmd_evidence_list,
            "standards.list": self._cmd_standards_list,
            "standards.set_status": self._cmd_standards_set_status,
            "standards.link_finding": self._cmd_standards_link_finding,
            "standards.link_evidence": self._cmd_standards_link_evidence,
            "cloud.candidates": self._cmd_cloud_candidates,
            "wordlists.generate": self._cmd_wordlists_generate,
            "settings.get": self._cmd_settings_get,
            "settings.set": self._cmd_settings_set,
            "settings.list": self._cmd_settings_list,
            "audit.list": self._cmd_audit_list,
        }

    def register_handler(self, command: str, handler: Callable[[Dict[str, Any]], Any]) -> None:
        self._handlers[command] = handler

    def dispatch(self, req: IPCRequest) -> IPCResponse:
        handler = self._handlers.get(req.command)
        if not handler:
            logger.warning("Rejected unpermitted IPC command: %s", req.command)
            return IPCResponse(
                request_id=req.request_id,
                success=False,
                error={
                    "code": "COMMAND_NOT_FOUND",
                    "message": f"Command '{req.command}' is not in allowlisted IPC commands",
                },
            )

        try:
            result = handler(req.payload)
            return IPCResponse(
                request_id=req.request_id,
                success=True,
                data=result,
            )
        except IPCError as err:
            return IPCResponse(
                request_id=req.request_id,
                success=False,
                error=err.to_dict(),
            )
        except Exception as err:
            logger.exception("Internal error processing IPC command: %s", req.command)
            return IPCResponse(
                request_id=req.request_id,
                success=False,
                error={
                    "code": "INTERNAL_ERROR",
                    "message": str(err),
                },
            )

    # Core Handlers
    def _cmd_ping(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return {"pong": True, "engine": "nextrace", "version": "0.1.1"}

    def _cmd_tools_registry(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        manifest_path = Path(__file__).resolve().parent.parent.parent.parent / "config" / "tool-manifest.yaml"
        if not manifest_path.exists():
            manifest_path = Path(__file__).resolve().parent.parent.parent / "config" / "tool-manifest.yaml"
        from nextrace.adapters.registry import ToolRegistry
        registry = ToolRegistry(manifest_path)
        return registry.list_all_tools()

    def _cmd_programs_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        include_archived = payload.get("include_archived", False)
        programs = self.program_repo.list_all(include_archived)
        return [p.model_dump() for p in programs]

    def _cmd_programs_get(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not pid:
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        prog = self.program_repo.get(pid)
        return prog.model_dump() if prog else None

    def _cmd_programs_create(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        name = payload.get("name")
        if not name or not name.strip():
            raise IPCError("INVALID_ARGUMENTS", "Program name cannot be empty")
        prog = Program(
            name=name.strip(),
            policy_url=payload.get("policy_url"),
            description=payload.get("description"),
        )
        created = self.program_repo.create(prog)
        return created.model_dump()

    def _cmd_scope_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not pid:
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        rules = self.scope_repo.list_by_program(pid)
        return [r.model_dump() for r in rules]

    def _cmd_scope_create_rule(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        pid = payload.get("program_id")
        pattern = payload.get("pattern")
        if not pid or not pattern:
            raise IPCError("INVALID_ARGUMENTS", "program_id and pattern are required")

        rule = ScopeRule(
            program_id=pid,
            rule_type=ScopeRuleType(payload.get("rule_type", "include")),
            matcher_type=MatcherType(payload.get("matcher_type", "domain")),
            pattern=pattern.strip(),
            scheme=payload.get("scheme"),
            port=payload.get("port"),
            wildcard=bool(payload.get("wildcard", False)),
            notes=payload.get("notes"),
        )
        created = self.scope_repo.create(rule)
        return created.model_dump()

    def _cmd_scope_delete_rule(self, payload: Dict[str, Any]) -> Dict[str, bool]:
        rid = payload.get("rule_id")
        if not rid:
            raise IPCError("INVALID_ARGUMENTS", "rule_id is required")
        deleted = self.scope_repo.delete(rid)
        return {"deleted": deleted}

    def _cmd_scope_evaluate(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        pid = payload.get("program_id")
        target = payload.get("target")
        if not pid or not target:
            raise IPCError("INVALID_ARGUMENTS", "program_id and target are required")

        rules = self.scope_repo.list_by_program(pid)
        guard = ScopeGuard(rules)
        decision = guard.evaluate(target)
        return decision.model_dump()

    def _cmd_assets_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not pid:
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        assets = self.asset_repo.list_by_program(pid)
        return [a.model_dump() for a in assets]

    def _cmd_assets_observations(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        program_id = payload.get("program_id")
        asset_id = payload.get("asset_id")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if not isinstance(asset_id, str) or not asset_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "asset_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        asset = self.asset_repo.get_by_id(asset_id)
        if asset is None or asset.program_id != program_id:
            raise IPCError("NOT_FOUND", "Asset does not exist in the selected program")
        return [item.model_dump() for item in self.asset_repo.list_observations(asset_id)]

    def _cmd_planner_plan(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not isinstance(pid, str) or not pid.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(pid) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        completed = payload.get("completed_test_ids", [])
        if not isinstance(completed, list) or any(not isinstance(item, str) for item in completed):
            raise IPCError("INVALID_ARGUMENTS", "completed_test_ids must be an array of strings")
        if len(completed) > 10000:
            raise IPCError("INVALID_ARGUMENTS", "At most 10000 completed test IDs may be supplied")
        assets = self.asset_repo.list_by_program(pid)
        plan = TestPlanner().plan(
            assets,
            completed_test_ids=completed,
            include_active=bool(payload.get("include_active", True)),
        )
        return [planned_test_to_dict(item) for item in plan[:1000]]

    def _cmd_jobs_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not pid:
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        jobs = self.job_repo.list_by_program(pid)
        return [j.model_dump() for j in jobs]


    def _cmd_jobs_preflight(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Persist a no-network scope preflight job; this command never launches tools."""
        program_id = payload.get("program_id")
        raw_targets = payload.get("targets")
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(raw_targets, list) or not raw_targets:
            raise IPCError("INVALID_ARGUMENTS", "targets must be a non-empty array")
        if len(raw_targets) > 100:
            raise IPCError("INVALID_ARGUMENTS", "At most 100 targets may be checked per preflight")
        targets = []
        seen = set()
        for target in raw_targets:
            if not isinstance(target, str) or not target.strip() or len(target) > 2048:
                raise IPCError("INVALID_ARGUMENTS", "Each target must be a non-empty string of at most 2048 characters")
            clean = target.strip()
            if any(ord(char) < 32 for char in clean):
                raise IPCError("INVALID_ARGUMENTS", "Targets must not contain control characters")
            if clean not in seen:
                targets.append(clean)
                seen.add(clean)
        if not targets:
            raise IPCError("INVALID_ARGUMENTS", "At least one unique target is required")

        rules = self.scope_repo.list_by_program(program_id)
        job = Job(
            program_id=program_id,
            job_type=JobType.SCOPE_PREFLIGHT,
            status=JobStatus.QUEUED,
            config_json={"mode": "no_network_scope_preflight", "target_count": len(targets)},
            scope_snapshot_json={"rules": [rule.model_dump() for rule in rules]},
        )
        self.job_repo.create(job)
        self.job_repo.record_event(JobEvent(
            job_id=job.id,
            level="info",
            event_type="PREFLIGHT_STARTED",
            message_safe="Scope-only preflight started; no network requests or external tools will be launched",
            details_redacted_json={"target_count": len(targets), "scope_rule_count": len(rules)},
        ))
        self.job_repo.update_status(job.id, JobStatus.VALIDATING_SCOPE)
        guard = ScopeGuard(rules)
        allowed = 0
        denied = 0
        for target in targets:
            decision = guard.evaluate(target)
            if decision.is_in_scope:
                allowed += 1
            else:
                denied += 1
                self.job_repo.record_event(JobEvent(
                    job_id=job.id,
                    level="warning",
                    event_type="SCOPE_DENIAL",
                    message_safe="A submitted target was rejected by the scope guard",
                    details_redacted_json={
                        "canonical_host": decision.canonical_host,
                        "denial_reason": decision.denial_reason or "No matching inclusion rule",
                    },
                ))
        summary = {
            "mode": "no_network_scope_preflight",
            "targets_checked": len(targets),
            "in_scope_count": allowed,
            "out_of_scope_count": denied,
            "network_requests": 0,
            "tools_launched": 0,
        }
        if allowed:
            final_status = JobStatus.COMPLETED
            error_code = None
            event_level = "info"
            event_type = "PREFLIGHT_FINISHED"
            message = "Scope preflight completed; no network activity was performed"
        else:
            final_status = JobStatus.FAILED
            error_code = "NO_IN_SCOPE_TARGETS"
            event_level = "error"
            event_type = "PREFLIGHT_DENIED"
            message = "Preflight denied: none of the submitted targets matched the program scope"
        self.job_repo.update_status(job.id, final_status, error_code=error_code, summary=summary)
        self.job_repo.record_event(JobEvent(
            job_id=job.id,
            level=event_level,
            event_type=event_type,
            message_safe=message,
            details_redacted_json=summary,
        ))
        completed = self.job_repo.get(job.id)
        if completed is None:
            raise IPCError("INTERNAL_ERROR", "Preflight job was not persisted")
        return completed.model_dump()

    def _cmd_jobs_run(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Execute a registered tool via the scope-aware engine orchestrator."""
        program_id = payload.get("program_id")
        tool_id = payload.get("tool_id")
        raw_targets = payload.get("targets")
        config = payload.get("config", {})
        if not isinstance(program_id, str) or not program_id.strip() or self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "A valid program_id is required")
        if not isinstance(tool_id, str) or not tool_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "tool_id is required")
        if not isinstance(raw_targets, list) or not 1 <= len(raw_targets) <= 50:
            raise IPCError("INVALID_ARGUMENTS", "targets must contain between 1 and 50 entries")
        if not isinstance(config, dict):
            raise IPCError("INVALID_ARGUMENTS", "config must be an object")
        stage = payload.get("stage")
        stage_tools = {
            "asset_discovery": {"subfinder", "dnsx"},
            "endpoint_discovery": {"httpx", "katana"},
            "content_discovery": {"ffuf"},
            "vulnerability_checks": {"nuclei"},
        }
        if stage is not None and (not isinstance(stage, str) or stage not in stage_tools):
            raise IPCError("INVALID_ARGUMENTS", "stage must be asset_discovery, endpoint_discovery, content_discovery, or vulnerability_checks")
        targets = []
        for target in raw_targets:
            if not isinstance(target, str) or not target.strip() or len(target) > 2048 or any(ord(ch) < 32 for ch in target):
                raise IPCError("INVALID_ARGUMENTS", "Invalid target value")
            if target.strip() not in targets:
                targets.append(target.strip())
        from nextrace.adapters.registry import ToolRegistry
        manifest = Path(__file__).resolve().parents[3] / "config" / "tool-manifest.yaml"
        if not manifest.exists():
            manifest = Path(__file__).resolve().parents[2] / "config" / "tool-manifest.yaml"
        registry = ToolRegistry(manifest)
        adapter = registry.adapters.get(tool_id)
        if adapter is None:
            raise IPCError("NOT_FOUND", "Tool is not registered")
        if not adapter.detect():
            raise IPCError("TOOL_NOT_INSTALLED", "Tool executable is not installed")
        job_types = {"subfinder": JobType.SUBDOMAIN_DISCOVERY, "dnsx": JobType.DNS_RESOLUTION,
                     "httpx": JobType.WEB_PROBING, "katana": JobType.CRAWL,
                     "nuclei": JobType.TEMPLATE_SCAN, "ffuf": JobType.FUZZING}
        if tool_id not in job_types:
            raise IPCError("UNSUPPORTED_TOOL", "No job type is mapped for this tool")
        if stage is not None and tool_id not in stage_tools[stage]:
            raise IPCError("INVALID_ARGUMENTS", f"Tool '{tool_id}' is not valid for stage '{stage}'")
        config = dict(config)
        config["recon_stage"] = stage or next(
            name for name, tools in stage_tools.items() if tool_id in tools
        )
        rules = self.scope_repo.list_by_program(program_id)
        job = Job(program_id=program_id, job_type=job_types[tool_id], status=JobStatus.QUEUED,
                  config_json=dict(config), scope_snapshot_json={"rules": [rule.model_dump() for rule in rules]})
        self.job_repo.create(job)
        # Do not block the single IPC reader while an adapter runs. This keeps the
        # command channel available for cancellation and status/event requests.
        job.config_json["target_snapshot"] = list(targets)
        job.config_json["tool_id"] = tool_id
        self.job_repo.update_config(job.id, job.config_json)

        return self._launch_existing_job(job, adapter, targets)

    def _launch_existing_job(self, job: Job, adapter: Any, targets: List[str]) -> Dict[str, Any]:
        self.job_repo.update_status(job.id, JobStatus.QUEUED)

        def execute() -> None:
            try:
                self._orchestrator.run_adapter_job_sync(job, adapter, targets)
            finally:
                with self._job_threads_lock:
                    self._job_threads.pop(job.id, None)

        worker = threading.Thread(target=execute, name=f"nextrace-job-{job.id[:8]}", daemon=True)
        with self._job_threads_lock:
            self._job_threads[job.id] = worker
        worker.start()
        refreshed = self.job_repo.get(job.id)
        if refreshed is None:
            raise IPCError("INTERNAL_ERROR", "Job was not persisted")
        return refreshed.model_dump()

    def _cmd_jobs_resume(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        job_id = payload.get("job_id")
        if not isinstance(job_id, str) or not job_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "job_id is required")
        job = self.job_repo.get(job_id)
        if job is None:
            raise IPCError("NOT_FOUND", "Job does not exist")
        if job.status not in {JobStatus.QUEUED, JobStatus.INTERRUPTED}:
            raise IPCError("INVALID_STATE", "Only queued or interrupted jobs can be resumed")
        tool_id = job.config_json.get("tool_id")
        targets = job.config_json.get("target_snapshot")
        if not isinstance(tool_id, str) or not isinstance(targets, list) or not targets:
            raise IPCError("RESUME_UNAVAILABLE", "Job has no safe adapter and target snapshot")
        from nextrace.adapters.registry import ToolRegistry
        manifest = Path(__file__).resolve().parents[3] / "config" / "tool-manifest.yaml"
        if not manifest.exists():
            manifest = Path(__file__).resolve().parents[2] / "config" / "tool-manifest.yaml"
        adapter = ToolRegistry(manifest).adapters.get(tool_id)
        if adapter is None or not adapter.detect():
            raise IPCError("TOOL_NOT_INSTALLED", "The original job tool is not installed")
        return self._launch_existing_job(job, adapter, [str(target) for target in targets])

    def _cmd_jobs_cancel(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        job_id = payload.get("job_id")
        if not isinstance(job_id, str) or not job_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "job_id is required")
        job = self.job_repo.get(job_id)
        if job is None:
            raise IPCError("NOT_FOUND", "Job does not exist")
        if job.status in {JobStatus.COMPLETED, JobStatus.PARTIAL, JobStatus.FAILED, JobStatus.CANCELLED, JobStatus.INTERRUPTED}:
            return job.model_dump()
        if not self._orchestrator.request_cancel(job_id):
            self.job_repo.update_status(job_id, JobStatus.CANCELLED)
            self.job_repo.record_event(JobEvent(
                job_id=job_id,
                level="warning",
                event_type="JOB_CANCELLED",
                message_safe="Queued job cancelled before tool execution",
            ))
        cancelled = self.job_repo.get(job_id)
        if cancelled is None:
            raise IPCError("INTERNAL_ERROR", "Cancelled job could not be loaded")
        return cancelled.model_dump()
    def _cmd_jobs_get(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        jid = payload.get("job_id")
        if not jid:
            raise IPCError("INVALID_ARGUMENTS", "job_id is required")
        job = self.job_repo.get(jid)
        return job.model_dump() if job else None

    def _cmd_jobs_list_events(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        jid = payload.get("job_id")
        if not jid:
            raise IPCError("INVALID_ARGUMENTS", "job_id is required")
        events = self.job_repo.list_events(jid)
        return [e.model_dump() for e in events]

    def _cmd_findings_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not pid:
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        findings = self.finding_repo.list_by_program(pid)
        return [{**f.model_dump(), "taxonomy": finding_taxonomy(f)} for f in findings]

    def _cmd_evidence_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        pid = payload.get("program_id")
        if not isinstance(pid, str) or not pid.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.database is None:
            raise IPCError("UNAVAILABLE", "Evidence listing is not configured")
        if self.program_repo.get(pid) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        cur = self.database.conn.cursor()
        cur.execute(
            "SELECT id, title, evidence_type, created_at FROM evidence WHERE program_id=? ORDER BY created_at DESC LIMIT 500",
            (pid,),
        )
        return [dict(row) for row in cur.fetchall()]

    def _standards_repo(self) -> StandardsChecklistRepository:
        if self.database is None:
            raise IPCError("UNAVAILABLE", "Standards checklist storage is not configured")
        return StandardsChecklistRepository(self.database)

    def _cmd_standards_list(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        pid = payload.get("program_id")
        if not isinstance(pid, str) or not pid.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(pid) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        repo = self._standards_repo()
        try:
            repo.ensure_program_catalog(pid)
            return {"items": repo.list_by_program(pid), "summary": repo.coverage_summary(pid)}
        except StandardsValidationError as error:
            raise IPCError("INVALID_ARGUMENTS", str(error)) from error

    def _cmd_standards_set_status(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        pid, item_id, status = payload.get("program_id"), payload.get("item_id"), payload.get("status")
        note = payload.get("note", "")
        if not all(isinstance(value, str) and value.strip() for value in (pid, item_id, status)):
            raise IPCError("INVALID_ARGUMENTS", "program_id, item_id, and status are required")
        if not isinstance(note, str) or len(note) > 2000:
            raise IPCError("INVALID_ARGUMENTS", "note must be text no longer than 2000 characters")
        try:
            repo = self._standards_repo()
            repo.set_status(pid, item_id, status, note)
            item = repo.get_item(pid, item_id)
        except StandardsValidationError as error:
            raise IPCError("INVALID_ARGUMENTS", str(error)) from error
        return item or {}

    def _cmd_standards_link_finding(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        pid, item_id, finding_id = payload.get("program_id"), payload.get("item_id"), payload.get("finding_id")
        if not all(isinstance(value, str) and value.strip() for value in (pid, item_id, finding_id)):
            raise IPCError("INVALID_ARGUMENTS", "program_id, item_id, and finding_id are required")
        try:
            repo = self._standards_repo()
            repo.link_finding(pid, item_id, finding_id)
            return repo.get_item(pid, item_id) or {}
        except StandardsValidationError as error:
            raise IPCError("INVALID_ARGUMENTS", str(error)) from error

    def _cmd_standards_link_evidence(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        pid, item_id, evidence_id = payload.get("program_id"), payload.get("item_id"), payload.get("evidence_id")
        if not all(isinstance(value, str) and value.strip() for value in (pid, item_id, evidence_id)):
            raise IPCError("INVALID_ARGUMENTS", "program_id, item_id, and evidence_id are required")
        try:
            repo = self._standards_repo()
            repo.link_evidence(pid, item_id, evidence_id)
            return repo.get_item(pid, item_id) or {}
        except StandardsValidationError as error:
            raise IPCError("INVALID_ARGUMENTS", str(error)) from error

    def _require_scoped_domain(self, program_id: Any, domain: Any) -> ScopeGuard:
        if not isinstance(program_id, str) or not program_id.strip():
            raise IPCError("INVALID_ARGUMENTS", "program_id is required")
        if self.program_repo.get(program_id) is None:
            raise IPCError("NOT_FOUND", "Program does not exist")
        if not isinstance(domain, str) or not domain or len(domain) > 253:
            raise IPCError("INVALID_ARGUMENTS", "A domain is required")
        guard = ScopeGuard(self.scope_repo.list_by_program(program_id))
        decision = guard.evaluate(domain)
        if not decision.is_in_scope:
            raise IPCError("SCOPE_DENIED", "Domain is not allowed by this program's current scope")
        return guard

    def _cmd_cloud_candidates(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        guard = self._require_scoped_domain(payload.get("program_id"), payload.get("domain"))
        from nextrace.cloud.candidates import suggest_cloud_candidates
        try:
            return suggest_cloud_candidates(payload["domain"], guard)
        except ValueError as error:
            raise IPCError("SCOPE_DENIED", str(error)) from error

    def _cmd_wordlists_generate(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        guard = self._require_scoped_domain(payload.get("program_id"), payload.get("domain"))
        domain = payload["domain"]
        decision = guard.evaluate(domain)
        if not decision.is_in_scope or decision.canonical_host != domain:
            raise IPCError("SCOPE_DENIED", "Domain must be canonical and explicitly in program scope")
        files = payload.get("files")
        if not isinstance(files, list) or len(files) > 20:
            raise IPCError("INVALID_ARGUMENTS", "files must be an array containing at most 20 selected files")
        from nextrace.wordlists.local_generator import WordlistInputError, generate_wordlist_from_texts
        try:
            words = generate_wordlist_from_texts(files, scope=domain)
        except WordlistInputError as error:
            raise IPCError("INVALID_ARGUMENTS", str(error)) from error
        return {"count": len(words), "words": words, "source": "user-selected local files", "network_used": False}

    def _cmd_findings_get(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        fid = payload.get("finding_id")
        if not fid:
            raise IPCError("INVALID_ARGUMENTS", "finding_id is required")
        finding = self.finding_repo.get(fid)
        return finding.model_dump() if finding else None

    def _cmd_findings_update_status(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        finding_id = payload.get("finding_id")
        raw_status = payload.get("new_status")
        review_reason = payload.get("review_reason")
        if not finding_id or not raw_status:
            raise IPCError("INVALID_ARGUMENTS", "finding_id and new_status are required")
        if not isinstance(review_reason, str) or not review_reason.strip():
            raise IPCError("INVALID_ARGUMENTS", "A non-empty review_reason is required")
        if len(review_reason) > 4000:
            raise IPCError("INVALID_ARGUMENTS", "review_reason must not exceed 4000 characters")
        try:
            new_status = FindingStatus(raw_status)
        except (TypeError, ValueError):
            raise IPCError("INVALID_ARGUMENTS", "Unsupported finding status") from None

        finding = self.finding_repo.get(finding_id)
        if finding is None:
            raise IPCError("NOT_FOUND", "Finding does not exist")
        if new_status == FindingStatus.VERIFIED and not finding.evidence_ids:
            raise IPCError("EVIDENCE_REQUIRED", "A finding must have linked evidence before it can be verified")

        self.finding_repo.update_status(finding_id, new_status, review_reason.strip())
        updated = self.finding_repo.get(finding_id)
        if updated is None:
            raise IPCError("INTERNAL_ERROR", "Finding disappeared after status update")
        return updated.model_dump()


    def _cmd_database_backup(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Create a verified, non-overwriting backup in the engine-owned backups directory."""
        if self.database is None:
            raise IPCError("UNAVAILABLE", "Database backup is not configured in this engine process")
        backup_dir = self.database.db_path.parent / "backups"
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        destination = backup_dir / f"nextrace_backup_{timestamp}.db"
        try:
            created = self.database.backup(destination)
            return {
                "path": str(created),
                "size_bytes": created.stat().st_size,
                "encrypted": self.database.is_encrypted,
                "integrity": "ok",
            }
        except Exception as error:
            logger.exception("Database backup failed")
            raise IPCError("BACKUP_FAILED", "Database backup failed; the original database was not modified") from error

    def _cmd_settings_get(self, payload: Dict[str, Any]) -> Any:
        key = payload.get("key")
        if not key:
            raise IPCError("INVALID_ARGUMENTS", "key is required")
        return self.settings_repo.get(key, payload.get("default"))

    def _cmd_settings_set(self, payload: Dict[str, Any]) -> Dict[str, bool]:
        key = payload.get("key")
        value = payload.get("value")
        if not key:
            raise IPCError("INVALID_ARGUMENTS", "key is required")
        self.settings_repo.set(key, value)
        return {"saved": True}

    def _cmd_settings_list(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self.settings_repo.list_all()

    def _cmd_audit_list(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        limit = payload.get("limit", 100)
        events = self.audit_repo.list_events(limit)
        return [e.model_dump() for e in events]
