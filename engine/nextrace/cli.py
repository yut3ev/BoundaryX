import argparse
import logging
import os
from pathlib import Path
import signal
import sys
import threading

from nextrace.config import get_default_data_dir, setup_engine_logging
from nextrace.ipc.dispatcher import CommandDispatcher
from nextrace.ipc.protocol import IPCError, IPCEvent, parse_ipc_line, serialize_ipc_event, serialize_ipc_response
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
from nextrace.web import LocalWebServer

logger = logging.getLogger("nextrace.engine")


def run_ipc_loop(dispatcher: CommandDispatcher) -> None:
    """
    Main IPC server loop reading newline-delimited JSON messages from STDIN
    and writing serialized JSON responses to STDOUT.
    """
    logger.info("NEXTRACE IPC sidecar loop started. Listening on STDIN...")
    output_lock = threading.Lock()

    def emit_event(event: dict) -> None:
        ipc_event = IPCEvent(
            job_id=event.get("job_id"),
            event_type=event.get("event_type", "JOB_EVENT"),
            payload={
                "level": event.get("level", "info"),
                "message_safe": event.get("message_safe", ""),
                "details_redacted_json": event.get("details_redacted_json", {}),
                "timestamp": event.get("timestamp"),
            },
        )
        with output_lock:
            sys.stdout.write(serialize_ipc_event(ipc_event) + "\n")
            sys.stdout.flush()

    dispatcher.event_sink = emit_event
    dispatcher._orchestrator.event_sink = emit_event

    # Set up signal handlers for graceful shutdown
    def handle_signal(sig, frame):
        logger.info("Received termination signal %s, exiting cleanly...", sig)
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    for line in sys.stdin:
        clean_line = line.strip()
        if not clean_line:
            continue
        try:
            req = parse_ipc_line(clean_line)
            resp = dispatcher.dispatch(req)
            out_str = serialize_ipc_response(resp)
            # Output directly to stdout followed by newline, then flush
            with output_lock:
                sys.stdout.write(out_str + "\n")
                sys.stdout.flush()
        except IPCError as err:
            err_resp = {
                "protocol_version": "1.0",
                "request_id": "unknown",
                "success": False,
                "error": err.to_dict(),
            }
            with output_lock:
                sys.stdout.write(serialize_ipc_response(err_resp) + "\n")
                sys.stdout.flush()
        except Exception as err:
            logger.exception("Unexpected error in IPC loop: %s", err)
            err_resp = {
                "protocol_version": "1.0",
                "request_id": "unknown",
                "success": False,
                "error": {"code": "FATAL_ERROR", "message": str(err)},
            }
            with output_lock:
                sys.stdout.write(serialize_ipc_response(err_resp) + "\n")
                sys.stdout.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="NEXTRACE Security Engine Sidecar & CLI")
    parser.add_argument("--ipc", action="store_true", help="Start engine in IPC sidecar mode (stdin/stdout)")
    parser.add_argument("--web", action="store_true", help="Start Local Web Mode on loopback with the real engine")
    parser.add_argument("--web-root", type=str, default=None, help="Built frontend directory for --web")
    parser.add_argument("--port", type=int, default=1420, help="Local Web Mode port (127.0.0.1 only)")
    parser.add_argument("--data-dir", type=str, default=None, help="Custom application data directory")
    parser.add_argument("--migrate", action="store_true", help="Run database migrations and exit")
    parser.add_argument("--ping", action="store_true", help="Quick self-check and exit")
    parser.add_argument("--encrypted-db", action="store_true", help="Use SQLCipher with an OS-keyring-managed database key")

    args = parser.parse_args()

    data_dir = Path(args.data_dir) if args.data_dir else get_default_data_dir()
    log_dir = data_dir / "logs"
    setup_engine_logging(log_dir)

    logger.info("Initializing NEXTRACE Engine with data dir: %s", data_dir)

    db_path = data_dir / "nextrace.db"
    use_encrypted_db = args.encrypted_db or os.environ.get("NEXTRACE_ENCRYPT_DATABASE") == "1"
    if use_encrypted_db:
        db = Database.open_encrypted_with_keyring(db_path)
        logger.info("Opened encrypted SQLCipher database using OS keyring")
    else:
        db = Database(db_path)

    # Migrations
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        meipass_migrations = Path(sys._MEIPASS) / "migrations"
        if meipass_migrations.exists():
            migrations_dir = meipass_migrations
        else:
            migrations_dir = Path(__file__).resolve().parent.parent / "migrations"
    else:
        migrations_dir = Path(__file__).resolve().parent.parent / "migrations"

    migration_runner = MigrationRunner(db, migrations_dir)
    applied = migration_runner.run_pending_migrations()
    if applied:
        logger.info("Applied migrations: %s", applied)

    if args.migrate:
        print(f"Migrations complete. Applied: {applied}")
        sys.exit(0)

    if args.ping:
        print("NEXTRACE Engine OK")
        sys.exit(0)

    # Initialize Repositories
    program_repo = ProgramRepository(db)
    scope_repo = ScopeRuleRepository(db)
    asset_repo = AssetRepository(db)
    job_repo = JobRepository(db)
    finding_repo = FindingRepository(db)
    settings_repo = SettingsRepository(db)
    audit_repo = AuditRepository(db)
    evidence_repo = EvidenceRepository(db)

    dispatcher = CommandDispatcher(
        program_repo=program_repo,
        scope_repo=scope_repo,
        asset_repo=asset_repo,
        job_repo=job_repo,
        finding_repo=finding_repo,
        settings_repo=settings_repo,
        audit_repo=audit_repo,
        database=db,
        evidence_repo=evidence_repo,
    )

    if args.web:
        web_root = Path(args.web_root) if args.web_root else _default_web_root()
        web_server = LocalWebServer(dispatcher, web_root=web_root, port=args.port)
        dispatcher.event_sink = web_server.emit_event
        dispatcher._orchestrator.event_sink = web_server.emit_event
        try:
            web_server.serve_forever()
        except KeyboardInterrupt:
            logger.info("Local Web Mode stopped by user")
            web_server.shutdown()
    elif args.ipc:
        run_ipc_loop(dispatcher)
    else:
        print("NEXTRACE Engine v0.1.1 ready. Use --ipc for sidecar mode or --help for options.")


def _default_web_root() -> Path:
    configured = os.environ.get("NEXTRACE_WEB_ROOT")
    if configured:
        return Path(configured)
    candidates = [
        Path.cwd() / "apps" / "desktop" / "dist",
        Path(__file__).resolve().parents[2] / "apps" / "desktop" / "dist",
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[0]


def web_main() -> None:
    """Console entry point for `nextrace-web`."""
    if "--web" not in sys.argv:
        sys.argv.append("--web")
    main()


if __name__ == "__main__":
    main()
