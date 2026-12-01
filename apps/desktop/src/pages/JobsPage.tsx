import React, { useEffect, useState } from "react";
import { XCircle } from "lucide-react";
import { Job, JobEvent, Program } from "../services/ipc";
import { ipc } from "../services/ipc";

interface JobsPageProps {
  program?: Program;
  jobs: Job[];
  onRefreshJobs: () => void;
}

export const JobsPage: React.FC<JobsPageProps> = ({ program, jobs, onRefreshJobs }) => {
  const [selectedJob, setSelectedJob] = useState<Job | null>(null);
  const [jobEvents, setJobEvents] = useState<JobEvent[]>([]);
  const [eventsLoading, setEventsLoading] = useState(false);
  const [eventsError, setEventsError] = useState<string | null>(null);
  const [preflightTargets, setPreflightTargets] = useState("");
  const [preflightBusy, setPreflightBusy] = useState(false);
  const [preflightError, setPreflightError] = useState<string | null>(null);
  const [preflightNotice, setPreflightNotice] = useState<string | null>(null);

  const selectedJobId = selectedJob?.id;

  const handleScopePreflight = async () => {
    if (!program?.id || preflightBusy) return;
    const targets = preflightTargets.split(/\\r?\\n/).map((value) => value.trim()).filter(Boolean);
    if (targets.length === 0) {
      setPreflightError("Enter at least one target, one per line.");
      return;
    }
    setPreflightBusy(true);
    setPreflightError(null);
    setPreflightNotice(null);
    try {
      const job = await ipc.sendCommand<Job>("jobs.preflight", {
        program_id: program.id,
        targets,
      });
      setSelectedJob(job);
      setPreflightTargets("");
      setPreflightNotice(
        job.status === "completed"
          ? `Preflight completed: ${job.summary_json.in_scope_count} in-scope, ${job.summary_json.out_of_scope_count} denied. No network requests were made.`
          : "Preflight denied: no submitted targets matched the configured scope.",
      );
      onRefreshJobs();
    } catch (error) {
      setPreflightError(error instanceof Error ? error.message : "Unable to run scope preflight.");
    } finally {
      setPreflightBusy(false);
    }
  };


  useEffect(() => {
    if (!selectedJobId) {
      setJobEvents([]);
      setEventsError(null);
      setEventsLoading(false);
      return;
    }

    let cancelled = false;
    setJobEvents([]);
    setEventsError(null);
    setEventsLoading(true);

    ipc.sendCommand<JobEvent[]>("jobs.list_events", { job_id: selectedJobId })
      .then((events) => {
        if (!cancelled) setJobEvents(Array.isArray(events) ? events : []);
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setEventsError(error instanceof Error ? error.message : "Unable to load job events.");
        }
      })
      .finally(() => {
        if (!cancelled) setEventsLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [selectedJobId]);

  return (
    <div className="page-body">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1.5rem" }}>
        <div>
          <h2 style={{ fontSize: "1.4rem", fontWeight: 700 }}>Reconnaissance & Jobs</h2>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem" }}>
            Review persisted job history, execution summaries, and the event trail recorded by the engine.
          </p>
        </div>
        <button className="btn btn-primary" disabled title="Job creation is not yet connected to the engine IPC.">
          Recon execution unavailable
        </button>
      </div>

      <div className="card" style={{ marginBottom: "1.25rem" }}>
        <h3 style={{ fontSize: "1rem", fontWeight: 600, marginBottom: "0.5rem" }}>Scope Preflight (No Network Activity)</h3>
        <p style={{ color: "var(--text-secondary)", fontSize: "0.8rem", marginBottom: "0.75rem" }}>
          Check targets against this program's saved scope rules. This creates a persisted job and event trail but never launches scanners or sends network requests.
        </p>
        <textarea
          className="form-input"
          rows={4}
          placeholder={"example.com\\napi.example.com\\nhttps://staging.example.com"}
          value={preflightTargets}
          onChange={(event) => setPreflightTargets(event.target.value)}
          disabled={!program || preflightBusy}
          aria-label="Targets for scope preflight"
          style={{ width: "100%", resize: "vertical", marginBottom: "0.75rem" }}
        />
        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "0.75rem" }}>
          <button className="btn btn-primary" onClick={handleScopePreflight} disabled={!program || preflightBusy || !preflightTargets.trim()}>
            {preflightBusy ? "Checking scope…" : "Run Scope Preflight"}
          </button>
          {!program && <span style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>Select a program first.</span>}
        </div>
        {preflightError && <div className="notice notice-warning" role="alert" style={{ marginTop: "0.75rem" }}>{preflightError}</div>}
        {preflightNotice && <div className="notice notice-info" role="status" style={{ marginTop: "0.75rem" }}>{preflightNotice}</div>}
      </div>
      <div className="notice notice-warning">
        Scope-only preflight jobs are available above. Actual Recon tool execution and cancellation remain disabled until a fully integrated, scope-checked workflow and required egress controls are available.
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: "1.5rem" }}>
        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Task Type</th>
                <th>Status</th>
                <th>Discovered</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {jobs.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: "center", padding: "2.5rem", color: "var(--text-muted)" }}>
                    No jobs are recorded yet. Run a Scope Preflight above; scanner execution is not enabled.
                  </td>
                </tr>
              ) : (
                jobs.map((job) => {
                  const isRunning = job.status === "running" || job.status === "validating_scope";
                  return (
                    <tr
                      key={job.id}
                      onClick={() => setSelectedJob(job)}
                      style={{ cursor: "pointer", background: selectedJob?.id === job.id ? "var(--bg-surface)" : undefined }}
                    >
                      <td style={{ fontFamily: "var(--font-mono)", fontWeight: 600 }}>{job.job_type}</td>
                      <td>
                        <span
                          className={`badge ${
                            job.status === "completed"
                              ? "badge-in-scope"
                              : isRunning
                              ? "badge-low"
                              : "badge-high"
                          }`}
                        >
                          {job.status}
                        </span>
                      </td>
                      <td>{job.summary_json?.discovered_count ?? 0} assets</td>
                      <td style={{ color: "var(--text-muted)", fontSize: "0.75rem" }}>
                        {new Date(job.created_at).toLocaleTimeString()}
                      </td>
                      <td>
                        {isRunning && (
                          <button
                            className="btn btn-danger"
                            disabled
                            title="Job cancellation is not yet connected to the engine IPC."
                            style={{ padding: "2px 6px", fontSize: "0.75rem" }}
                          >
                            <XCircle size={12} /> Cancel
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {selectedJob && (
          <div className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1rem" }}>
              <h3 style={{ fontSize: "1rem", fontWeight: 600 }}>Task Execution Details</h3>
              <button
                onClick={() => setSelectedJob(null)}
                aria-label="Close job details"
                style={{ background: "none", border: "none", color: "var(--text-muted)", cursor: "pointer" }}
              >
                ✕
              </button>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 260px), 1fr))", gap: "1rem" }}>
              <div>
                <label className="form-label">Task ID</label>
                <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.75rem", overflowWrap: "anywhere" }}>{selectedJob.id}</div>
              </div>
              <div>
                <label className="form-label">Summary Metrics</label>
                <pre style={{ background: "var(--bg-primary)", padding: "0.5rem", borderRadius: "4px", fontSize: "0.75rem", overflowX: "auto" }}>
                  {JSON.stringify(selectedJob.summary_json, null, 2)}
                </pre>
              </div>
            </div>

            <div style={{ marginTop: "1.25rem" }}>
              <h4 style={{ fontSize: "0.9rem", fontWeight: 600, marginBottom: "0.75rem" }}>
                Execution Timeline ({jobEvents.length})
              </h4>
              {eventsLoading && (
                <p style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>Loading recorded events…</p>
              )}
              {eventsError && (
                <div className="notice notice-warning" role="alert">
                  Could not load the job event history: {eventsError}
                </div>
              )}
              {!eventsLoading && !eventsError && jobEvents.length === 0 && (
                <p style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>No execution events are recorded for this job.</p>
              )}
              {!eventsLoading && !eventsError && jobEvents.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
                  {jobEvents.map((event) => (
                    <div
                      key={event.id}
                      style={{
                        borderLeft: `3px solid ${
                          event.level === "error"
                            ? "var(--error)"
                            : event.level === "warning"
                            ? "var(--warning)"
                            : "var(--border-strong)"
                        }`,
                        padding: "0.25rem 0 0.25rem 0.75rem",
                        minWidth: 0,
                      }}
                    >
                      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "0.5rem" }}>
                        <span className={`badge ${
                          event.level === "error"
                            ? "badge-high"
                            : event.level === "warning"
                            ? "badge-low"
                            : "badge-unrated"
                        }`}>{event.level}</span>
                        <strong style={{ fontSize: "0.8rem" }}>{event.event_type.replace(/_/g, " ")}</strong>
                        <span style={{ color: "var(--text-muted)", fontSize: "0.7rem" }}>
                          {new Date(event.timestamp).toLocaleString()}
                        </span>
                      </div>
                      <p style={{ fontSize: "0.8rem", marginTop: "0.35rem", overflowWrap: "anywhere" }}>{event.message_safe}</p>
                      {event.details_redacted_json && Object.keys(event.details_redacted_json).length > 0 && (
                        <details style={{ marginTop: "0.4rem", fontSize: "0.75rem" }}>
                          <summary style={{ cursor: "pointer", color: "var(--text-secondary)" }}>View redacted event details</summary>
                          <pre style={{ background: "var(--bg-primary)", padding: "0.5rem", borderRadius: "4px", marginTop: "0.4rem", overflowX: "auto" }}>
                            {JSON.stringify(event.details_redacted_json, null, 2)}
                          </pre>
                        </details>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
