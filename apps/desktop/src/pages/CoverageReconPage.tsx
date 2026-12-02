import React, { useEffect, useMemo, useState } from "react";
import { CheckCircle2, Cloud, Download, FileCode2, Link2, RefreshCw, ShieldCheck, WandSparkles } from "lucide-react";
import { EvidenceSummary, Finding, Program, ScopeRule, StandardsChecklistItem, ipc } from "../services/ipc";

type CloudCandidate = { provider: string; resource_type: string; name: string; status: "candidate"; verified: false; source_pattern: string };
type CoverageResponse = { items: StandardsChecklistItem[]; summary: { untested: number; "tested-but-uncovered": number; covered: number; total: number } };
type SelectedFile = { name: string; content: string };

interface Props { program?: Program; findings: Finding[]; }

export const CoverageReconPage: React.FC<Props> = ({ program, findings }) => {
  const [items, setItems] = useState<StandardsChecklistItem[]>([]);
  const [summary, setSummary] = useState<CoverageResponse["summary"]>({ untested: 0, "tested-but-uncovered": 0, covered: 0, total: 0 });
  const [evidence, setEvidence] = useState<EvidenceSummary[]>([]);
  const [scopeRules, setScopeRules] = useState<ScopeRule[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<Record<string, string>>({});
  const [selectedEvidence, setSelectedEvidence] = useState<Record<string, string>>({});
  const [domain, setDomain] = useState("");
  const [cloudCandidates, setCloudCandidates] = useState<CloudCandidate[]>([]);
  const [wordFiles, setWordFiles] = useState<SelectedFile[]>([]);
  const [words, setWords] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const allowedDomains = useMemo(() => scopeRules
    .filter((rule) => rule.rule_type === "include" && rule.matcher_type === "domain")
    .map((rule) => rule.pattern.replace(/^\*\./, "").trim().toLowerCase())
    .filter((host, index, all) => host && all.indexOf(host) === index), [scopeRules]);

  const reload = async () => {
    if (!program) { setItems([]); setEvidence([]); setScopeRules([]); return; }
    setLoading(true); setError("");
    try {
      const [checklist, evidenceRows, rules] = await Promise.all([
        ipc.sendCommand<CoverageResponse>("standards.list", { program_id: program.id }),
        ipc.sendCommand<EvidenceSummary[]>("evidence.list", { program_id: program.id }),
        ipc.sendCommand<ScopeRule[]>("scope.list", { program_id: program.id }),
      ]);
      setItems(checklist.items); setSummary(checklist.summary); setEvidence(evidenceRows); setScopeRules(rules);
      const first = rules.find((rule) => rule.rule_type === "include" && rule.matcher_type === "domain");
      if (!domain && first) setDomain(first.pattern.replace(/^\*\./, "").trim().toLowerCase());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load standards and scope records.");
    } finally { setLoading(false); }
  };

  useEffect(() => { void reload(); }, [program?.id]);

  const setControlStatus = async (item: StandardsChecklistItem, status: "tested" | "untested") => {
    if (!program) return;
    setBusy(item.id); setError(""); setNotice("");
    try {
      await ipc.sendCommand("standards.set_status", { program_id: program.id, item_id: item.id, status, note: item.note || "" });
      await reload();
      setNotice(`${item.control_id} status saved. Coverage still depends on linked evidence or a finding.`);
    } catch (err) { setError(err instanceof Error ? err.message : "Could not update the checklist item."); }
    finally { setBusy(""); }
  };

  const linkReference = async (item: StandardsChecklistItem, kind: "finding" | "evidence") => {
    if (!program) return;
    const refId = kind === "finding" ? selectedFinding[item.id] : selectedEvidence[item.id];
    if (!refId) return;
    setBusy(item.id); setError(""); setNotice("");
    try {
      await ipc.sendCommand(`standards.link_${kind}`, {
        program_id: program.id, item_id: item.id,
        ...(kind === "finding" ? { finding_id: refId } : { evidence_id: refId }),
      });
      await reload();
      setNotice(`${kind === "finding" ? "Finding" : "Evidence"} linked to ${item.control_id}.`);
    } catch (err) { setError(err instanceof Error ? err.message : "Could not link this reference."); }
    finally { setBusy(""); }
  };

  const inspectCloudCandidates = async () => {
    if (!program || !domain) return;
    setBusy("cloud"); setError(""); setNotice(""); setCloudCandidates([]);
    try {
      const result = await ipc.sendCommand<CloudCandidate[]>("cloud.candidates", { program_id: program.id, domain });
      setCloudCandidates(result);
      setNotice(`Generated ${result.length} unverified name candidates locally; no DNS, HTTP or cloud API was queried.`);
    } catch (err) { setError(err instanceof Error ? err.message : "Cloud candidate generation failed."); }
    finally { setBusy(""); }
  };

  const chooseFiles = async (event: React.ChangeEvent<HTMLInputElement>) => {
    setError(""); setWords([]); setWordFiles([]);
    const files = Array.from(event.target.files || []);
    if (files.length > 20) { setError("Choose no more than 20 local files."); event.target.value = ""; return; }
    try {
      let total = 0;
      const selected: SelectedFile[] = [];
      for (const file of files) {
        total += file.size;
        if (file.size > 512 * 1024 || total > 512 * 1024) throw new Error("Selected files must total no more than 512 KiB.");
        selected.push({ name: file.name, content: await file.text() });
      }
      setWordFiles(selected);
    } catch (err) { setError(err instanceof Error ? err.message : "Could not read the selected local files."); }
    event.target.value = "";
  };

  const generateWords = async () => {
    if (!program || !domain || !wordFiles.length) return;
    setBusy("wordlist"); setError(""); setNotice(""); setWords([]);
    try {
      const result = await ipc.sendCommand<{ words: string[]; count: number; network_used: false }>("wordlists.generate", {
        program_id: program.id, domain, files: wordFiles,
      });
      setWords(result.words);
      setNotice(`Generated ${result.count} suggestions from selected files. Nothing was requested from the network.`);
    } catch (err) { setError(err instanceof Error ? err.message : "Wordlist generation failed."); }
    finally { setBusy(""); }
  };

  const downloadWords = () => {
    if (!words.length) return;
    const url = URL.createObjectURL(new Blob([`${words.join("\n")}\n`], { type: "text/plain;charset=utf-8" }));
    const link = document.createElement("a"); link.href = url; link.download = "nextrace-local-wordlist.txt";
    document.body.appendChild(link); link.click(); link.remove(); window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const percent = summary.total ? Math.round((summary.covered / summary.total) * 100) : 0;

  return <div className="page-body coverage-recon-page">
    <header className="coverage-page-heading">
      <div><span className="section-kicker">EVIDENCE-LED ASSESSMENT</span><h2>Standards &amp; Recon</h2>
        <p>Track a curated OWASP checklist and run local, scope-bound candidate generation. No unverified candidate is reported as a discovered resource.</p></div>
      <button className="btn btn-secondary" onClick={() => void reload()} disabled={!program || loading}><RefreshCw size={15}/> Refresh</button>
    </header>

    {!program && <div className="notice notice-info">Select or create a program before using scoped coverage and recon features.</div>}
    {error && <div className="notice notice-error" role="alert">{error}</div>}
    {notice && <div className="notice notice-info" role="status">{notice}</div>}

    <section className="card standards-panel">
      <div className="coverage-panel-title"><div><span className="section-kicker">OWASP WSTG 4.2 · ASVS 5.0</span><h3>Checklist &amp; coverage map</h3></div><ShieldCheck size={20}/></div>
      <p className="feature-caption">Curated starter controls, not the complete standards. “Covered” requires a saved evidence or finding link; manually marking an item tested alone does not count as coverage.</p>
      <div className="coverage-stats">
        <div><strong>{summary.covered}/{summary.total}</strong><span>evidence-backed coverage · {percent}%</span></div>
        <div><strong>{summary["tested-but-uncovered"]}</strong><span>tested, no linked record</span></div>
        <div><strong>{summary.untested}</strong><span>not tested</span></div>
        <div className="coverage-progress" aria-label={`Evidence-backed coverage ${percent}%`}><i style={{ width: `${percent}%` }}/></div>
      </div>
      {loading ? <p className="empty-state">Loading checklist…</p> : items.length === 0 ? <p className="empty-state">No checklist items are available yet.</p> : <div className="standards-list">
        {items.map((item) => <article className="standard-item" key={item.id}>
          <div className="standard-item-top"><div><span className="standard-control-id">{item.control_id}</span><span className={`coverage-pill coverage-${item.coverage}`}>{item.coverage.replace(/-/g, " ")}</span>
            <h4>{item.title}</h4><a href={item.url} target="_blank" rel="noreferrer">{item.standard} {item.version} reference</a></div>
            <label className="standard-status">Test state<select className="form-input" value={item.status} disabled={busy === item.id} onChange={(e) => void setControlStatus(item, e.target.value as "tested" | "untested")}><option value="untested">Not tested</option><option value="tested">Tested</option></select></label>
          </div>
          <div className="standard-links">
            <label><span>Link finding</span><select className="form-input" value={selectedFinding[item.id] || ""} onChange={(e) => setSelectedFinding((v) => ({ ...v, [item.id]: e.target.value }))}><option value="">Choose recorded finding…</option>{findings.map((f) => <option key={f.id} value={f.id}>{f.title} · {f.status}</option>)}</select><button className="btn btn-secondary" disabled={!selectedFinding[item.id] || busy === item.id} onClick={() => void linkReference(item, "finding")}><Link2 size={13}/> Link</button><small>{item.finding_ids.length} linked</small></label>
            <label><span>Link evidence</span><select className="form-input" value={selectedEvidence[item.id] || ""} onChange={(e) => setSelectedEvidence((v) => ({ ...v, [item.id]: e.target.value }))}><option value="">Choose recorded evidence…</option>{evidence.map((e) => <option key={e.id} value={e.id}>{e.title} · {e.evidence_type}</option>)}</select><button className="btn btn-secondary" disabled={!selectedEvidence[item.id] || busy === item.id} onClick={() => void linkReference(item, "evidence")}><Link2 size={13}/> Link</button><small>{item.evidence_ids.length} linked</small></label>
          </div>
        </article>)}
      </div>}
    </section>

    <section className="recon-tools-grid">
      <article className="card recon-tool-card"><div className="coverage-panel-title"><div><span className="section-kicker">OFFLINE CANDIDATES</span><h3><Cloud size={18}/> Cloud resource name suggestions</h3></div></div>
        <p className="feature-caption">Derives possible AWS, Azure and GCP storage, function, and registry names from an in-scope domain. It does not check DNS, contact providers, or prove that a resource exists.</p>
        <label className="form-label" htmlFor="cloud-domain">Authorized domain</label><select id="cloud-domain" className="form-input" value={domain} onChange={(e) => { setDomain(e.target.value); setCloudCandidates([]); }} disabled={!allowedDomains.length}><option value="">Choose included domain…</option>{allowedDomains.map((host) => <option value={host} key={host}>{host}</option>)}</select>
        {!allowedDomains.length && <small className="feature-caption">Add an explicit domain include rule to this program first.</small>}
        <button className="btn btn-primary" onClick={() => void inspectCloudCandidates()} disabled={!program || !domain || busy === "cloud" || !allowedDomains.length}>{busy === "cloud" ? "Generating…" : "Generate candidate names"}</button>
        {cloudCandidates.length > 0 && <div className="candidate-list" aria-live="polite">{cloudCandidates.map((candidate, index) => <div key={`${candidate.provider}-${candidate.resource_type}-${candidate.name}-${index}`}><span><b>{candidate.provider}</b> · {candidate.resource_type}</span><code>{candidate.name}</code><em>candidate · unverified</em></div>)}</div>}
      </article>

      <article className="card recon-tool-card"><div className="coverage-panel-title"><div><span className="section-kicker">LOCAL FILES ONLY</span><h3><FileCode2 size={18}/> Smart wordlist suggestions</h3></div></div>
        <p className="feature-caption">Select JS, HTML, JSON, or text files already on your device. The engine parses them locally, filters credential-like values, and never fetches URLs.</p>
        <label className="form-label" htmlFor="wordlist-domain">Scope filter</label><select id="wordlist-domain" className="form-input" value={domain} onChange={(e) => setDomain(e.target.value)} disabled={!allowedDomains.length}><option value="">Choose included domain…</option>{allowedDomains.map((host) => <option value={host} key={host}>{host}</option>)}</select>
        <label className="form-label" htmlFor="wordlist-files">Choose local files (max 20; 512 KiB total)</label><input id="wordlist-files" className="form-input file-input" type="file" multiple accept=".js,.mjs,.cjs,.html,.json,.jsonl,.txt" onChange={(e) => void chooseFiles(e)} disabled={!allowedDomains.length}/>
        {wordFiles.length > 0 && <small className="feature-caption">Selected {wordFiles.length} file(s); contents are held in memory only until generation.</small>}
        <button className="btn btn-primary" onClick={() => void generateWords()} disabled={!program || !domain || !wordFiles.length || busy === "wordlist"}>{busy === "wordlist" ? "Extracting locally…" : <><WandSparkles size={15}/> Generate wordlist</>}</button>
        {words.length > 0 && <div className="wordlist-results"><div><b>{words.length} unique suggestions</b><button className="btn btn-secondary" onClick={downloadWords}><Download size={14}/> Download</button></div><pre>{words.slice(0, 120).join("\n")}{words.length > 120 ? `\n… ${words.length - 120} more` : ""}</pre></div>}
      </article>
    </section>
    <p className="coverage-footnote"><CheckCircle2 size={13}/> Coverage values are calculated from local records. Cloud results and generated words remain suggestions until independently reviewed.</p>
  </div>;
};
