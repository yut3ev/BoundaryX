"""Persistence and evidence-derived coverage for the curated OWASP catalog."""
from datetime import datetime, timezone
import uuid
from typing import Any, Dict, List, Optional

from nextrace.standards.catalog import CATALOG
from nextrace.storage.database import Database


class StandardsValidationError(ValueError):
    """A requested standard control or project reference is invalid."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class StandardsChecklistRepository:
    def __init__(self, db: Database):
        self.db = db

    def ensure_program_catalog(self, program_id: str) -> None:
        """Materialize the curated catalog for a program exactly once."""
        if not self.db.conn.execute("SELECT 1 FROM programs WHERE id = ?", (program_id,)).fetchone():
            raise StandardsValidationError("Unknown project/program")
        for control_id in CATALOG:
            self.add_control(program_id, control_id)

    def add_control(self, program_id: str, control_id: str) -> Dict[str, Any]:
        if control_id not in CATALOG:
            raise StandardsValidationError(f"Unsupported curated control ID: {control_id}")
        now = _now()
        item_id = str(uuid.uuid4())
        with self.db.transaction() as cur:
            if not cur.execute("SELECT 1 FROM programs WHERE id = ?", (program_id,)).fetchone():
                raise StandardsValidationError("Unknown project/program")
            cur.execute(
                """INSERT OR IGNORE INTO standards_checklist_items
                (id, program_id, control_id, status, note, created_at, updated_at)
                VALUES (?, ?, ?, 'untested', '', ?, ?)""",
                (item_id, program_id, control_id, now, now),
            )
            cur.execute("SELECT id FROM standards_checklist_items WHERE program_id=? AND control_id=?", (program_id, control_id))
            item_id = cur.fetchone()[0]
        return self.get_item(program_id, item_id)

    def set_status(self, program_id: str, item_id: str, status: str, note: str = "") -> None:
        if status not in ("untested", "tested"):
            raise StandardsValidationError("Status must be 'untested' or 'tested'")
        with self.db.transaction() as cur:
            cur.execute(
                "UPDATE standards_checklist_items SET status=?, note=?, updated_at=? WHERE id=? AND program_id=?",
                (status, note, _now(), item_id, program_id),
            )
            if cur.rowcount != 1:
                raise StandardsValidationError("Checklist item does not belong to this project")

    def _validate_project_reference(self, cur, table: str, ref_id: str, program_id: str) -> None:
        if table == "evidence":
            row = cur.execute("SELECT 1 FROM evidence WHERE id=? AND program_id=?", (ref_id, program_id)).fetchone()
        elif table == "findings":
            row = cur.execute("SELECT 1 FROM findings WHERE id=? AND program_id=?", (ref_id, program_id)).fetchone()
        else:
            raise AssertionError("unsupported reference table")
        if not row:
            raise StandardsValidationError(f"Unknown {table} ID or reference belongs to another project")

    def _link(self, program_id: str, item_id: str, ref_id: str, table: str) -> None:
        with self.db.transaction() as cur:
            cur.execute("SELECT 1 FROM standards_checklist_items WHERE id=? AND program_id=?", (item_id, program_id))
            if not cur.fetchone():
                raise StandardsValidationError("Checklist item does not belong to this project")
            self._validate_project_reference(cur, table, ref_id, program_id)
            link_table, ref_column = (("standards_item_evidence", "evidence_id") if table == "evidence"
                                      else ("standards_item_findings", "finding_id"))
            cur.execute(f"INSERT OR IGNORE INTO {link_table}(item_id, {ref_column}) VALUES (?, ?)", (item_id, ref_id))

    def link_evidence(self, program_id: str, item_id: str, evidence_id: str) -> None:
        self._link(program_id, item_id, evidence_id, "evidence")

    def link_finding(self, program_id: str, item_id: str, finding_id: str) -> None:
        self._link(program_id, item_id, finding_id, "findings")

    def get_item(self, program_id: str, item_id: str) -> Optional[Dict[str, Any]]:
        cur = self.db.conn.cursor()
        cur.execute("SELECT * FROM standards_checklist_items WHERE program_id=? AND id=?", (program_id, item_id))
        row = cur.fetchone()
        if not row:
            return None
        result = dict(row)
        result.update(CATALOG[result["control_id"]])
        result["evidence_ids"] = [r[0] for r in cur.execute(
            "SELECT evidence_id FROM standards_item_evidence WHERE item_id=? ORDER BY evidence_id", (item_id,))]
        result["finding_ids"] = [r[0] for r in cur.execute(
            "SELECT finding_id FROM standards_item_findings WHERE item_id=? ORDER BY finding_id", (item_id,))]
        result["coverage"] = self._coverage(result)
        return result

    @staticmethod
    def _coverage(item: Dict[str, Any]) -> str:
        if item["evidence_ids"] or item["finding_ids"]:
            return "covered"
        if item["status"] == "tested":
            return "tested-but-uncovered"
        return "untested"

    def list_by_program(self, program_id: str) -> List[Dict[str, Any]]:
        cur = self.db.conn.cursor()
        cur.execute("SELECT id FROM standards_checklist_items WHERE program_id=? ORDER BY control_id", (program_id,))
        return [self.get_item(program_id, row[0]) for row in cur.fetchall()]

    def coverage_summary(self, program_id: str) -> Dict[str, int]:
        counts = {"untested": 0, "tested-but-uncovered": 0, "covered": 0}
        for item in self.list_by_program(program_id):
            counts[item["coverage"]] += 1
        counts["total"] = sum(counts.values())
        return counts
