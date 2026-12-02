from boundaryx.domain.enums import AssetType, ScopeStatus
from boundaryx.domain.models import Asset, Program
from boundaryx.ipc.protocol import IPCRequest
from test_ipc_preflight import build_dispatcher


def test_planner_plan_is_allowlisted_and_scope_filtered(tmp_path):
    db, repos, dispatcher = build_dispatcher(tmp_path)
    try:
        program = repos["program"].create(Program(name="Planner Test"))
        repos["asset"].upsert(Asset(
            program_id=program.id,
            asset_type=AssetType.URL,
            canonical_value="https://app.example.test/login",
            display_value="https://app.example.test/login",
            scope_status=ScopeStatus.IN_SCOPE,
        ))
        repos["asset"].upsert(Asset(
            program_id=program.id,
            asset_type=AssetType.URL,
            canonical_value="https://outside.invalid/login",
            display_value="https://outside.invalid/login",
            scope_status=ScopeStatus.OUT_OF_SCOPE,
        ))
        response = dispatcher.dispatch(IPCRequest(
            request_id="planner-test",
            command="planner.plan",
            payload={"program_id": program.id},
        ))
        assert response.success is True
        assert response.data
        assert {item["asset_value"] for item in response.data} == {"https://app.example.test/login"}
        assert all(item["requires_approval"] is True for item in response.data)
        assert all("argv" not in item for item in response.data)
    finally:
        db.close()
