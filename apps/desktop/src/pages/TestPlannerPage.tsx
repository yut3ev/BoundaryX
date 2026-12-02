import React, { useEffect, useState } from "react";
import { ClipboardList, ShieldAlert } from "lucide-react";
import { ipc, Program } from "../services/ipc";

interface TestPlannerPageProps { program?: Program; }
interface PlannedTest { asset_id:string; asset_value:string; test_id:string; title:string; stage:string; tool_id:string; rationale:string; priority:number; active:boolean; requires_approval:boolean; prerequisites:string[]; }

export const TestPlannerPage: React.FC<TestPlannerPageProps> = ({ program }) => {
  const [plan, setPlan] = useState<PlannedTest[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    if (!program?.id) { setPlan([]); return () => { cancelled = true; }; }
    setLoading(true); setError(null);
    ipc.sendCommand<PlannedTest[]>("planner.plan", { program_id: program.id })
      .then((items) => { if (!cancelled) setPlan(items); })
      .catch((reason) => { if (!cancelled) setError(reason instanceof Error ? reason.message : "Planner request failed"); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [program?.id]);

  return <div className="page-body">
    <div style={{marginBottom:"1.5rem"}}><h2 style={{fontSize:"1.4rem",fontWeight:700}}>Authorization Test Planner</h2><p style={{color:"var(--text-secondary)",fontSize:".85rem"}}>Evidence-backed recommendations{program ? ` for ${program.name}` : ""}; planning never launches a tool.</p></div>
    {!program && <div className="card empty-state"><ClipboardList size={30}/><h3>No program selected</h3><p>Select an authorized program before generating a plan.</p></div>}
    {loading && <div className="card"><p className="muted">Loading the engine-backed plan…</p></div>}
    {error && <div className="notice notice-error"><ShieldAlert size={16}/> {error}</div>}
    {!loading && !error && program && plan.length === 0 && <div className="card empty-state"><ClipboardList size={30}/><h3>No eligible tests</h3><p>The engine found no in-scope assets requiring a new recommendation.</p></div>}
    {!loading && !error && plan.length > 0 && <div className="card"><div style={{display:"flex",justifyContent:"space-between",gap:"1rem",alignItems:"center",marginBottom:"1rem"}}><h3>Engine-generated plan</h3><span className="badge badge-in-scope">{plan.length} recommendations</span></div>{plan.map((item) => <div key={item.test_id} className="finding-preview" style={{display:"grid",gap:".35rem"}}><div style={{display:"flex",justifyContent:"space-between",gap:"1rem",flexWrap:"wrap"}}><strong>{item.title}</strong><span className="badge badge-info">Priority {item.priority}</span></div><span style={{color:"var(--text-muted)",fontSize:".78rem"}}>{item.asset_value} · {item.tool_id} · {item.stage}</span><p>{item.rationale}</p><small style={{color:"var(--text-muted)"}}>Approval required · prerequisites: {item.prerequisites.join(", ")}</small></div>)}</div>}
  </div>;
};
