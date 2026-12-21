"""Document signed raw-body endpoints without asking FastAPI to parse them twice."""

from fastapi import FastAPI
from pydantic.json_schema import models_json_schema

from app.schemas import (
    CapabilityRequest,
    CreateSessionRequest,
    FreezeRequest,
    MandateRequest,
    ReviewRequest,
)


def document_requests(app: FastAPI) -> None:
    mapping = {
        "/v1/sessions": CreateSessionRequest,
        "/v1/capabilities": CapabilityRequest,
        "/v1/mandates": MandateRequest,
        "/v1/freezes": FreezeRequest,
        "/v1/reviews": ReviewRequest,
    }
    base = app.openapi

    def schema():
        if app.openapi_schema:
            return app.openapi_schema
        spec = base()
        refs, definitions = models_json_schema(
            [(model, "validation") for model in mapping.values()],
            ref_template="#/components/schemas/{model}",
        )
        spec["components"]["schemas"].update(definitions["$defs"])
        schemes = spec["components"].setdefault("securitySchemes", {})
        schemes["Capability"] = {"type": "http", "scheme": "bearer"}
        schemes["PrincipalKey"] = {"type": "http", "scheme": "bearer"}
        for path, operations in spec["paths"].items():
            if path.startswith(("/admin/", "/v1/dockets/")) or path == "/v1/metrics":
                for method in ("get", "post"):
                    if method in operations:
                        operations[method]["security"] = [{"PrincipalKey": []}]
        for path, model in mapping.items():
            post = spec["paths"][path]["post"]
            post["requestBody"] = {
                "required": True,
                "content": {"application/json": {"schema": refs[model, "validation"]}},
            }
            post["parameters"] = [
                {"name": header, "in": "header", "required": True, "schema": {"type": "string"}}
                for header in ("X-Agent-Id", "X-Nonce", "X-Signature")
            ]
            if path in {"/v1/mandates", "/v1/freezes", "/v1/reviews"}:
                post["security"] = [{"Capability": []}]
                post["responses"]["409"] = {
                    "description": "Invalid transition, conflict or clock skew"
                }
            for code, msg in [
                (401, "Invalid signature or nonce"),
                (403, "Permission or policy denial"),
                (413, "Request exceeds 4 MiB"),
                (422, "Invalid JSON or request shape"),
            ]:
                post["responses"].setdefault(str(code), {"description": msg})
        return spec

    app.openapi = schema  # type: ignore[method-assign]
