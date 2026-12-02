import logging
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Dict, List, Optional, Protocol, Sequence, Tuple

logger = logging.getLogger("boundaryx.jobs.supervisor")

MAX_OUTPUT_BYTES = 10 * 1024 * 1024  # Maximum captured bytes per stream
READ_CHUNK_BYTES = 64 * 1024


class ProcessExecutionError(Exception):
    pass


class ProcessTimeoutError(ProcessExecutionError):
    pass


class ProcessOutputLimitError(ProcessExecutionError):
    """Raised when a child process exceeds the configured output limit."""


class EgressArgvWrapper(Protocol):
    def wrap_argv(self, argv: Sequence[str], allowed_addresses: Sequence[str]) -> List[str]:
        """Wrap argv in an OS-enforced egress boundary."""


class ProcessSupervisor:
    """
    Subprocess execution manager.

    - Executes argv arrays only; never uses shell=True.
    - Uses process groups for clean termination of child process trees.
    - Drains stdout and stderr concurrently to prevent pipe-buffer deadlocks.
    - Enforces timeout, cancellation, and output limits while the process runs.
    - Removes common application credentials from the child environment.
    """

    @staticmethod
    def get_sanitized_env() -> Dict[str, str]:
        """Build a minimal child environment instead of inheriting arbitrary secrets."""
        common = {
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "TMPDIR",
            "TMP",
            "TEMP",
            "LANG",
            "LC_ALL",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "XDG_CONFIG_HOME",
        }
        windows = {
            "SYSTEMROOT",
            "WINDIR",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "PATHEXT",
            "COMSPEC",
        }
        allowed = common | (windows if sys.platform == "win32" else set())
        return {
            key: value
            for key, value in os.environ.items()
            if key.upper() in allowed and value
        }

    @staticmethod
    def _decode_output(data: bytearray) -> str:
        return bytes(data).decode("utf-8", errors="replace")

    def run_command(
        self,
        argv: List[str],
        cwd: Optional[Path] = None,
        timeout_seconds: int = 300,
        cancel_event: Optional[threading.Event] = None,
        egress_backend: Optional[EgressArgvWrapper] = None,
        allowed_addresses: Optional[Sequence[str]] = None,
    ) -> Tuple[int, str, str]:
        """
        Runs a subprocess with bounded, concurrent output collection.

        Returns (exit_code, stdout, stderr). Cancellation returns exit code -1.
        Exceeding MAX_OUTPUT_BYTES on either stream terminates the process and
        raises ProcessOutputLimitError rather than silently truncating output.
        """
        if not isinstance(argv, list) or not argv or not isinstance(argv[0], str) or not argv[0]:
            raise ProcessExecutionError("Argv must be a non-empty list of strings")
        if any(not isinstance(arg, str) or chr(0) in arg for arg in argv):
            raise ProcessExecutionError("Every argv item must be a string without NUL bytes")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, int)
            or not 1 <= timeout_seconds <= 3600
        ):
            raise ProcessExecutionError("timeout_seconds must be an integer between 1 and 3600")

        creationflags = 0
        popen_options = {}
        if sys.platform == "win32":
            creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_options["start_new_session"] = True

        launch_argv = argv
        if egress_backend is not None:
            try:
                launch_argv = egress_backend.wrap_argv(argv, allowed_addresses or [])
            except (TypeError, ValueError) as exc:
                raise ProcessExecutionError(f"Invalid egress boundary configuration: {exc}") from exc

        try:
            proc = subprocess.Popen(
                launch_argv,
                cwd=str(cwd) if cwd else None,
                env=self.get_sanitized_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=False,
                bufsize=0,
                creationflags=creationflags,
                **popen_options,
            )
        except FileNotFoundError as exc:
            raise ProcessExecutionError(f"Executable not found: {launch_argv[0]}") from exc
        except Exception as exc:
            raise ProcessExecutionError(
                f"Failed to spawn process {launch_argv[0]}: {exc}"
            ) from exc

        stdout_data = bytearray()
        stderr_data = bytearray()
        output_limit_exceeded = threading.Event()
        reader_errors: List[BaseException] = []

        def drain_stream(stream, destination: bytearray) -> None:
            try:
                while True:
                    chunk = stream.read(READ_CHUNK_BYTES)
                    if not chunk:
                        return
                    remaining = MAX_OUTPUT_BYTES - len(destination)
                    if remaining > 0:
                        destination.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        output_limit_exceeded.set()
                        # Continue draining until the parent terminates the child.
            except (OSError, ValueError) as exc:
                reader_errors.append(exc)

        assert proc.stdout is not None
        assert proc.stderr is not None
        readers = [
            threading.Thread(
                target=drain_stream,
                args=(proc.stdout, stdout_data),
                name=f"boundaryx-stdout-{proc.pid}",
                daemon=True,
            ),
            threading.Thread(
                target=drain_stream,
                args=(proc.stderr, stderr_data),
                name=f"boundaryx-stderr-{proc.pid}",
                daemon=True,
            ),
        ]
        for reader in readers:
            reader.start()

        def kill_process_tree() -> None:
            try:
                if sys.platform == "win32":
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                        timeout=5,
                    )
                else:
                    os.killpg(proc.pid, signal.SIGKILL)
            except (OSError, subprocess.SubprocessError):
                try:
                    proc.kill()
                except OSError:
                    pass

        started_at = time.monotonic()
        cancelled = False
        timed_out = False

        while proc.poll() is None:
            if output_limit_exceeded.is_set():
                kill_process_tree()
                break
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                logger.info("Cancellation requested; terminating process %d", proc.pid)
                kill_process_tree()
                break
            if time.monotonic() - started_at >= timeout_seconds:
                timed_out = True
                logger.warning("Process %d timed out after %d seconds", proc.pid, timeout_seconds)
                kill_process_tree()
                break
            time.sleep(0.05)

        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            kill_process_tree()
            proc.wait()

        for reader in readers:
            reader.join(timeout=5)

        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()

        if any(reader.is_alive() for reader in readers):
            raise ProcessExecutionError("Timed out while collecting child process output")
        if reader_errors:
            raise ProcessExecutionError(f"Failed while reading process output: {reader_errors[0]}")
        if output_limit_exceeded.is_set():
            raise ProcessOutputLimitError(
                f"Process output exceeded the {MAX_OUTPUT_BYTES}-byte per-stream limit"
            )
        if timed_out:
            raise ProcessTimeoutError(f"Process timed out after {timeout_seconds} seconds")
        if cancelled:
            return -1, self._decode_output(stdout_data), "Process cancelled by user"

        return proc.returncode, self._decode_output(stdout_data), self._decode_output(stderr_data)
