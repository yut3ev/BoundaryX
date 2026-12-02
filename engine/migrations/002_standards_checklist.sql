-- Curated standards checklist and normalized project-bound references.
CREATE TABLE IF NOT EXISTS standards_checklist_items (
    id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    control_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'untested' CHECK(status IN ('untested', 'tested')),
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(program_id, control_id)
);
CREATE INDEX IF NOT EXISTS idx_standards_items_program ON standards_checklist_items(program_id);

CREATE TABLE IF NOT EXISTS standards_item_evidence (
    item_id TEXT NOT NULL REFERENCES standards_checklist_items(id) ON DELETE CASCADE,
    evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    PRIMARY KEY(item_id, evidence_id)
);
CREATE TABLE IF NOT EXISTS standards_item_findings (
    item_id TEXT NOT NULL REFERENCES standards_checklist_items(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    PRIMARY KEY(item_id, finding_id)
);
