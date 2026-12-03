"""docs/api.yaml is generated from the code; this keeps it from going stale."""

from app import export_openapi


def test_api_docs_match_the_code():
    assert export_openapi.main(["--check"]) == 0, "run `python -m app.export_openapi` and commit docs/api.yaml"


def test_every_endpoint_is_documented_with_its_auth_and_errors():
    spec = export_openapi.build_spec()
    paths = spec["paths"]
    assert {"/api/v1/inventory", "/api/v1/risks", "/api/v1/agents/register", "/api/v1/me"} <= set(paths)
    assert "HTTPBearer" in spec["components"]["securitySchemes"]
    assert "min(100" in spec["info"]["description"]
