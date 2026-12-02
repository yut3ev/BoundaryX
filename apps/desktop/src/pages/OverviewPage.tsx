import React, { useEffect, useState } from "react";
import { Shield, Globe, Bug, PlayCircle, ArrowRight, LockKeyhole, Radar, FileCheck2 } from "lucide-react";
import { Program, Asset, Finding, Job } from "../services/ipc";

interface OverviewPageProps {
  program?: Program;
  assets: Asset[];
  findings: Finding[];
  jobs: Job[];
  onNavigate: (tab: string) => void;
}

const workspaceNotes = [
  "Every job target is checked against the selected program scope before execution.",
  "Imported HAR and OpenAPI files are parsed locally; importing does not contact a target.",
  "Only evidence recorded in this workspace is included in assessment reports.",
  "External scanner execution depends on an installed adapter and available egress enforcement.",
];

export const OverviewPage: React.FC<OverviewPageProps> = ({ program, assets, findings, jobs, onNavigate }) => {
  const [noteIndex, setNoteIndex] = useState(0);
  const inScopeCount = assets.filter((asset) => asset.scope_status === "in_scope").length;
  const verifiedFindings = findings.filter((finding) => finding.status === "verified").length;
  const runningJobs = jobs.filter((job) => job.status === "running" || job.status === "validating_scope").length;

  useEffect(() => {
    const timer = window.setInterval(() => setNoteIndex((current) => (current + 1) % workspaceNotes.length), 5200);
    return () => window.clearInterval(timer);
  }, []);

  return (
    <div className="page-body overview-page">
      <section className="overview-hero">
        <div className="overview-hero-copy">
          <div className="eyebrow"><span className="hero-orbit" /> NEXTRACE / SECURITY RESEARCH WORKSPACE</div>
          <h1>See the surface.<br /><span>Verify the boundary.</span></h1>
          <p>One evidence-led workspace for authorized reconnaissance, access-control testing, and clear assessment reporting.</p>
          <div className="workspace-briefing" aria-live="polite" aria-atomic="true">
            <span className="workspace-briefing-label">WORKSPACE NOTE</span>
            <span key={noteIndex} className="workspace-briefing-text">{workspaceNotes[noteIndex]}</span>
          </div>
        </div>
        <div className="hero-emblem" aria-hidden="true"><div className="hero-ring hero-ring-one"/><div className="hero-ring hero-ring-two"/><img src="/nextrace-mark.svg" alt=""/><span className="hero-emblem-core"/></div>
        <div className="hero-foot"><span>ACTIVE PROGRAM</span><strong>{program?.name || "No program selected"}</strong><button className="hero-link" onClick={() => onNavigate("programs")}>Configure scope <ArrowRight size={14}/></button></div>
      </section>

      <div className="overview-section-heading"><div><span className="section-kicker">LIVE WORKSPACE RECORDS</span><h2>Command Center</h2></div><span className="record-stamp">LOCAL DATA · NO TELEMETRY</span></div>
      <div className="overview-metrics">
        <div className="card metric-card"><div className="metric-top"><span>Discovered assets</span><Globe size={17}/></div><strong>{assets.length}</strong><small>{inScopeCount} recorded in scope</small></div>
        <div className="card metric-card"><div className="metric-top"><span>Assessment findings</span><Bug size={17}/></div><strong>{findings.length}</strong><small>{verifiedFindings} human-verified</small></div>
        <div className="card metric-card"><div className="metric-top"><span>Recon operations</span><PlayCircle size={17}/></div><strong>{jobs.length}</strong><small>{runningJobs} currently active</small></div>
        <div className="card metric-card metric-policy"><div className="metric-top"><span>Authorization</span><Shield size={17}/></div><strong>Required</strong><small>Scope checked per operation</small></div>
      </div>

      <div className="overview-lower-grid">
        <section className="card workflow-card">
          <div className="panel-heading"><div><span className="section-kicker">EVIDENCE-LED WORKFLOW</span><h3>From scope to report</h3></div><LockKeyhole size={17}/></div>
          <div className="workflow-steps">
            <button className="workflow-step" onClick={() => onNavigate("programs")}><span className="workflow-icon"><Shield size={16}/></span><span><b>01 · Define scope</b><small>Record program boundaries and exclusions.</small></span><ArrowRight size={14}/></button>
            <button className="workflow-step" onClick={() => onNavigate("assets")}><span className="workflow-icon"><Radar size={16}/></span><span><b>02 · Map assets</b><small>Review imported or tool-discovered assets.</small></span><ArrowRight size={14}/></button>
            <button className="workflow-step" onClick={() => onNavigate("planner")}><span className="workflow-icon"><Bug size={16}/></span><span><b>03 · Plan & verify</b><small>Use scoped checks and document evidence.</small></span><ArrowRight size={14}/></button>
            <button className="workflow-step" onClick={() => onNavigate("reports")}><span className="workflow-icon"><FileCheck2 size={16}/></span><span><b>04 · Report findings</b><small>Export only recorded workspace data.</small></span><ArrowRight size={14}/></button>
          </div>
          <div className="scope-footnote">Active scanner capabilities vary by adapter and OS-level egress policy. NexTrace does not promise automatic vulnerability discovery.</div>
        </section>
        <section className="card recent-findings-card">
          <div className="panel-heading"><div><span className="section-kicker">REVIEW QUEUE</span><h3>Recent findings</h3></div><button className="text-action" onClick={() => onNavigate("findings")}>View all <ArrowRight size={13}/></button></div>
          {findings.length === 0 ? <div className="empty-findings"><Bug size={23}/><strong>No findings recorded</strong><span>Findings appear here after they are documented in this workspace.</span></div> : <div className="recent-finding-list">{findings.slice(0, 4).map((finding) => <button className="recent-finding" key={finding.id} onClick={() => onNavigate("findings")}><span className="finding-title">{finding.title}</span><span className={`badge badge-${finding.severity}`}>{finding.severity}</span><small>{finding.status.replace(/_/g, " ")}</small></button>)}</div>}
        </section>
      </div>
    </div>
  );
};
