"""Turn a rule's response spec into status, headers and body bytes (the Mock addon puts them on the flow)."""

import json
import mimetypes
from typing import List, Tuple

from .rules import ResponseSpec


def materialize_response(spec: ResponseSpec) -> Tuple[int, List[Tuple[str, str]], bytes]:
    headers = list(spec.headers)
    body = b""
    default_content_type = None
    if spec.body is not None:
        if spec.body.kind == "json":
            body = json.dumps(spec.body.json_value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            default_content_type = "application/json"
        elif spec.body.kind == "text":
            body = (spec.body.text or "").encode("utf-8")
            default_content_type = "text/plain; charset=utf-8"
        else:
            body = spec.body.file_path.read_bytes()
            default_content_type = mimetypes.guess_type(str(spec.body.file_path))[0] or "application/octet-stream"
    if default_content_type and not any(name.lower() == "content-type" for name, _ in headers):
        headers.append(("Content-Type", default_content_type))
    return spec.status if spec.status is not None else 200, headers, body
