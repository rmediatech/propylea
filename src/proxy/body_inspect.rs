//! Bounded (64 KB) L7 body inspection for JSON & form-urlencoded POST/PUT/PATCH payloads.

use super::BoxedBody;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::CONTENT_TYPE;
use hyper::{Method, Request, Response, StatusCode};
use phylax::canonicalize::Canonicalizer;
use phylax::payload_guard::PayloadGuard;
use phylax::sqli_tokenizer::SqliTokenizer;
use phylax::ssrf_shield::{SsrfShield, SsrfVerdict};

const MAX_INSPECT_BYTES: usize = 65_536;

pub(super) async fn inspect_or_passthrough(
    req: Request<hyper::body::Incoming>,
    enabled: bool,
    bypass: bool,
) -> Result<Request<BoxedBody>, Response<BoxedBody>> {
    let inspectable_method = matches!(*req.method(), Method::POST | Method::PUT | Method::PATCH);
    let ct = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let inspectable_ct =
        ct.contains("application/json") || ct.contains("application/x-www-form-urlencoded");

    if !enabled || bypass || !inspectable_method || !inspectable_ct {
        return Ok(req.map(|b| b.boxed()));
    }

    let path = req.uri().path().to_string();
    let (parts, body) = req.into_parts();
    let collected = match Limited::new(body, MAX_INSPECT_BYTES).collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return Err(block_resp(StatusCode::PAYLOAD_TOO_LARGE, "Request body exceeds 64 KB inspection limit"));
        }
    };

    let mut fields = Vec::new();
    if ct.contains("application/x-www-form-urlencoded") {
        if let Ok(s) = std::str::from_utf8(&collected) {
            for pair in s.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    fields.push((k.replace('+', " "), v.replace('+', " ")));
                }
            }
        }
    } else if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&collected) {
        collect_json("", &json, &mut fields, 0);
    }

    for (k, v) in &fields {
        let canon = Canonicalizer::canonicalize(v);
        if canon.is_evasion_attempt() {
            return Err(block_resp(StatusCode::FORBIDDEN, &format!("Field '{k}': encoding evasion detected")));
        }
        if let Err(e) = PayloadGuard::inspect(&path, &canon.text) {
            return Err(block_resp(StatusCode::FORBIDDEN, &format!("Field '{k}': {}", e.description())));
        }
        if SqliTokenizer::inspect(&canon.text).is_some() {
            return Err(block_resp(StatusCode::FORBIDDEN, &format!("SQL injection detected in field '{k}'")));
        }
        if (v.contains("://") || canon.text.contains("://"))
            && SsrfShield::inspect_url_candidate(&canon.text) != SsrfVerdict::Allow
        {
            return Err(block_resp(StatusCode::FORBIDDEN, &format!("SSRF blocked in field '{k}'")));
        }
    }

    Ok(Request::from_parts(parts, Full::new(collected).map_err(|e| match e {}).boxed()))
}

fn collect_json(prefix: &str, val: &serde_json::Value, out: &mut Vec<(String, String)>, depth: usize) {
    if depth > 8 || out.len() > 256 {
        return;
    }
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                collect_json(k, v, out, depth + 1);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                collect_json(prefix, v, out, depth + 1);
            }
        }
        serde_json::Value::String(s) => out.push((prefix.to_string(), s.clone())),
        serde_json::Value::Number(n) => out.push((prefix.to_string(), n.to_string())),
        serde_json::Value::Bool(b) => out.push((prefix.to_string(), b.to_string())),
        serde_json::Value::Null => {}
    }
}

fn block_resp(status: StatusCode, msg: &str) -> Response<BoxedBody> {
    let mut res = Response::new(
        Full::new(Bytes::from(format!("{{\"status\":\"BLOCKED\",\"error\":\"{msg}\"}}\n")))
            .map_err(|e| match e {})
            .boxed(),
    );
    *res.status_mut() = status;
    res
}
