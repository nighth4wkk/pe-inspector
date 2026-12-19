# HTTP API

## GET /api/health

Returns `200` if the parser binary exists and is executable. This endpoint does not run the parser.

```json
{"status":"ok","max_upload_bytes":20971520,"parser_revision":"c1b336814f240f6df47254e902d9216e68ab8077+web-fixes"}
```

## POST /api/analyze

| Request field | Value |
|---|---|
| Content-Type | `application/octet-stream` |
| Content-Length | Required file size in bytes, from `1` to `20971520` |
| X-Filename | A `.exe` filename up to 200 characters, percent-encoded as UTF-8. Defaults to `sample.exe`. |
| Body | Raw `.exe` bytes |

The API checks the `.exe` extension, MZ and PE signatures, PE32 or PE32+ optional header, and section bounds.

Example `200` response (hashes and duration are illustrative):

```json
{
  "meta": {
    "filename": "example.exe",
    "size": 4096,
    "parser_revision": "c1b336814f240f6df47254e902d9216e68ab8077+web-fixes",
    "duration_ms": 50
  },
  "data": {
    "file": {
      "path": "example.exe", "size": 4096, "type": "PE32+",
      "machine": "AMD64", "subsystem": "WINDOWS_CUI", "timestamp_raw": 0
    },
    "hashes": {"md5": "32 hex characters", "sha256": "64 hex characters"},
    "headers": {
      "nt_signature": "PE", "nt_signature_raw": "0x4550",
      "entry_point_rva": "0x1000", "image_base": "0x140000000",
      "num_of_sections": "0x1", "section_alignment": "0x1000",
      "file_alignment": "0x200", "major_subsystem_version": "0x6",
      "minor_subsystem_version": "0x0", "number_of_rva": "0x10"
    },
    "sections": [
      {"name":".text","rva":"0x1000","virtual_size":3584,"raw_size":3584,
       "raw_offset":"0x200","characteristics":["CNT_CODE","MEM_EXECUTE","MEM_READ"]}
    ],
    "exports": {"count":0,"functions":[]},
    "imports": [
      {"name":"KERNEL32.dll","functions":[{"name":"ExitProcess"},{"name":"#66"}]}
    ]
  },
  "directories": [
    {"name":"Export","rva":"0x0","size":0},
    {"name":"Import","rva":"0x1200","size":60},
    {"name":"Resources","rva":"0x0","size":0}
  ]
}
```

- `meta` describes the upload and analysis. `data` comes from the C parser, with `data.file.path` set to the uploaded filename without any directory components.
- `directories` lists the first three data directories declared in the PE header: Export, Import, and Resources.
- RVAs are hexadecimal strings. Sizes and counts are JSON numbers. `imports` and `exports.functions` are arrays and may be empty; `exports.count` counts named exports.

## Errors

The `code` field is intended for clients. The `message` field contains a human-readable message, usually in Russian.

```json
{"error":{"code":"invalid_pe","message":"Не найдена сигнатура MZ.","request_id":"correlation-id"}}
```

| HTTP | Code | Meaning |
|---|---|---|
| 400 | `empty_file`, `invalid_filename`, `incomplete_upload`, `invalid_request` | Invalid upload |
| 404 | `not_found` | Unknown path |
| 405 | `method_not_allowed` | Unsupported method; see the `Allow` header |
| 411 | `length_required` | Missing or invalid `Content-Length` |
| 413 | `file_too_large` | Upload exceeds 20 MiB |
| 415 | `unsupported_media_type` | Unsupported `Content-Type` |
| 422 | `invalid_pe`, `parser_limit`, `parser_rejected` | Invalid or unsupported PE, or a parser limit was reached |
| 429 | `rate_limited` | Nginx rate or connection limit reached |
| 500 | `internal_error` | Unexpected server error; see server logs |
| 502 | `invalid_parser_output` | Missing or invalid parser output |
| 503 | `busy`, `parser_unavailable` | Both analysis slots are busy, or the parser could not start |
| 504 | `parser_timeout` | The parser exceeded its time limit |

API responses include `X-Request-ID` and `Cache-Control: no-store`. The API also sends `Retry-After: 3` for HTTP 503 and 504. Nginx-generated 413 and 429 responses omit `error.request_id`. If the upstream is unreachable, Nginx may return an HTML error page instead of JSON.
