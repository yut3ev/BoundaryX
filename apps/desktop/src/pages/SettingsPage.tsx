import React, { useState } from "react";
import { Key, Database, ShieldAlert, RefreshCw, CheckCircle2 } from "lucide-react";
import { DatabaseBackupResult, ipc } from "../services/ipc";

export const SettingsPage: React.FC = () => {
  const [backup, setBackup] = useState<DatabaseBackupResult | null>(null);
  const [backupError, setBackupError] = useState<string | null>(null);
  const [backupBusy, setBackupBusy] = useState(false);

  const createBackup = async () => {
    if (backupBusy) return;
    setBackupBusy(true);
    setBackupError(null);
    setBackup(null);
    try {
      const result = await ipc.sendCommand<DatabaseBackupResult>("database.backup");
      setBackup(result);
    } catch (error) {
      setBackupError(error instanceof Error ? error.message : "Database backup failed.");
    } finally {
      setBackupBusy(false);
    }
  };

  return (
    <div className="page-body">
      <div style={{ marginBottom: "1.5rem" }}>
        <h2 style={{ fontSize: "1.4rem", fontWeight: 700 }}>Settings &amp; Integrations</h2>
        <p style={{ color: "var(--text-secondary)", fontSize: ".85rem" }}>Current integration and local storage capabilities.</p>
      </div>

      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".75rem" }}>
          <Key size={18} color="var(--accent)" />
          <h3>Gemini Analyst (Optional)</h3>
        </div>
        <div className="notice notice-warning">
          <ShieldAlert size={16} /> Gemini credential management and connection testing are not wired to desktop IPC. Controls remain unavailable rather than claiming a key was stored or a connection succeeded.
        </div>
        <p style={{ fontSize: ".85rem", color: "var(--text-secondary)", lineHeight: 1.6, marginTop: ".8rem" }}>
          The Python engine contains a Gemini provider and local SecretStore, but desktop IPC has no secure commands to configure or test it. Do not paste an API key here until the integration is implemented.
        </p>
        <button className="btn btn-secondary" disabled style={{ marginTop: "1rem" }}>Gemini setup unavailable</button>
      </div>

      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".75rem" }}>
          <Database size={18} color="var(--border-focus)" />
          <h3>Local Storage &amp; Backups</h3>
        </div>
        <p style={{ fontSize: ".85rem", color: "var(--text-secondary)", lineHeight: 1.6 }}>
          Create a consistent database backup in the engine-managed backups directory. Existing backups are never overwritten; encrypted databases remain encrypted.
        </p>
        <button className="btn btn-primary" onClick={createBackup} disabled={backupBusy} style={{ marginTop: "1rem" }}>
          <RefreshCw size={14} /> {backupBusy ? "Creating verified backup…" : "Create Database Backup"}
        </button>
        {backupError && <div className="notice notice-error" role="alert" style={{ marginTop: ".9rem" }}>{backupError}</div>}
        {backup && (
          <div className="notice notice-success" role="status" style={{ marginTop: ".9rem" }}>
            <CheckCircle2 size={16} />
            <div style={{ minWidth: 0 }}>
              <strong>Backup verified successfully</strong>
              <div style={{ marginTop: ".25rem", overflowWrap: "anywhere" }}>{backup.path}</div>
              <div style={{ marginTop: ".25rem" }}>
                {(backup.size_bytes / 1024).toFixed(1)} KiB · {backup.encrypted ? "SQLCipher encrypted" : "SQLite"} · Integrity: {backup.integrity}
              </div>
            </div>
          </div>
        )}
        <p style={{ fontSize: ".75rem", color: "var(--text-muted)", marginTop: ".75rem" }}>
          Browser preview cannot create local database backups. Run the installed Tauri desktop app to use this command.
        </p>
      </div>
    </div>
  );
};
