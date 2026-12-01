import sys
import threading
import time

import pytest

from boundaryx.jobs.process_supervisor import (
    MAX_OUTPUT_BYTES,
    ProcessExecutionError,
    ProcessOutputLimitError,
    ProcessSupervisor,
    ProcessTimeoutError,
)


def test_supervisor_runs_command():
    supervisor = ProcessSupervisor()
    code, out, err = supervisor.run_command([sys.executable, "-c", "print('hello from python')"])
    assert code == 0
    assert "hello from python" in out


def test_supervisor_sanitizes_environment():
    supervisor = ProcessSupervisor()
    code, out, err = supervisor.run_command(
        [sys.executable, "-c", "import os; print('GEMINI_API_KEY' in os.environ)"]
    )
    assert code == 0
    assert "False" in out


def test_supervisor_timeout():
    supervisor = ProcessSupervisor()
    with pytest.raises(ProcessTimeoutError):
        supervisor.run_command([sys.executable, "-c", "import time; time.sleep(5)"], timeout_seconds=1)


def test_supervisor_cancellation():
    supervisor = ProcessSupervisor()
    cancel_event = threading.Event()

    def cancel_after_delay():
        time.sleep(0.5)
        cancel_event.set()

    threading.Thread(target=cancel_after_delay).start()
    code, out, err = supervisor.run_command(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        timeout_seconds=20,
        cancel_event=cancel_event,
    )
    assert code == -1
    assert "cancelled" in err.lower()


def test_supervisor_drains_stdout_and_stderr_concurrently():
    supervisor = ProcessSupervisor()
    script = (
        "import sys; "
        "sys.stdout.write('o' * 2_000_000); sys.stdout.flush(); "
        "sys.stderr.write('e' * 2_000_000); sys.stderr.flush()"
    )
    code, out, err = supervisor.run_command([sys.executable, "-c", script], timeout_seconds=10)
    assert code == 0
    assert len(out) == 2_000_000
    assert len(err) == 2_000_000


def test_supervisor_enforces_output_limit_during_execution():
    supervisor = ProcessSupervisor()
    script = f"import sys; sys.stdout.write('x' * {MAX_OUTPUT_BYTES + 1}); sys.stdout.flush()"
    with pytest.raises(ProcessOutputLimitError):
        supervisor.run_command([sys.executable, "-c", script], timeout_seconds=10)



def test_supervisor_environment_uses_allowlist(monkeypatch):
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setenv("HOME", "/tmp/boundaryx")
    monkeypatch.setenv("GEMINI_API_KEY", "must-not-leak")
    monkeypatch.setenv("CUSTOM_SECRET_TOKEN", "must-not-leak")
    monkeypatch.setenv("SSL_CERT_FILE", "/etc/ssl/cert.pem")

    env = ProcessSupervisor.get_sanitized_env()
    assert env.get("PATH") == "/usr/bin"
    assert env.get("HOME") == "/tmp/boundaryx"
    assert env.get("SSL_CERT_FILE") == "/etc/ssl/cert.pem"
    assert "GEMINI_API_KEY" not in env
    assert "CUSTOM_SECRET_TOKEN" not in env



@pytest.mark.parametrize(
    "argv,timeout",
    [
        ([], 10),
        ([sys.executable, "bad\x00argument"], 10),
        ([sys.executable, "-c", "pass"], 0),
        ([sys.executable, "-c", "pass"], True),
        ([sys.executable, "-c", "pass"], 3601),
    ],
)
def test_supervisor_rejects_invalid_argv_and_timeout(argv, timeout):
    with pytest.raises(ProcessExecutionError):
        ProcessSupervisor().run_command(argv, timeout_seconds=timeout)
