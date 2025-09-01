from mitmproxy import http, ctx
import json, threading, queue, requests, re, time, os

# Runtime state
URL_PATTERNS = []
CAPTURE_REQUEST = True
CAPTURE_RESPONSE = False
INLINE_GATE = False

# Async queue so we don't block client traffic
_q = queue.Queue()

def load(loader):
    """
    Declare custom options so `--set` works.
    """
    loader.add_option(
        "validator_url",
        str,
        os.environ.get("VALIDATOR_URL", ""),
        "Remote validator URL to POST captured payloads (JSON)."
    )
    loader.add_option(
        "patterns",
        str,
        r"http://192.168.86.62:2000/",
        "Pipe-separated regex patterns to match request URLs, e.g. 'https://api\\.example\\.com/v1/.*|.*/checkout$'."
    )
    loader.add_option(
        "inline_gate",
        bool,
        False,
        "If true, block/alter traffic when validator returns ok:false."
    )

def configure(updated):
    """
    React to option changes (initial load & when --set is used).
    """
    global URL_PATTERNS, INLINE_GATE
    if "patterns" in updated or "inline_gate" in updated or "validator_url" in updated:
        # Compile patterns
        pats = (ctx.options.patterns or "").split("|")
        URL_PATTERNS = [re.compile(p.strip()) for p in pats if p.strip()]
        INLINE_GATE = bool(ctx.options.inline_gate)

        if not URL_PATTERNS:
            ctx.log.warn("No URL patterns configured; nothing will be captured.")
        if not ctx.options.validator_url:
            ctx.log.warn("validator_url not set; will only log locally (no remote POST).")

def _worker():
    while True:
        item = _q.get()
        if item is None:
            break
        url = ctx.options.validator_url
        ctx.log.warn(url)
        if not url:
            ctx.log.warn(f"[tap] {item['direction']} {item['method']} {item.get('status','')} {item['url']}")
            _q.task_done()
            continue
        try:
            resp = requests.post(url, json=item.get("body_json"), timeout=3)
            pretty_json_string = json.dumps(resp.json(), indent=2) 
            ctx.log.warn(pretty_json_string)
        except Exception as e:
            ctx.log.warn(f"validator post failed: {e}")
        finally:
            _q.task_done()

_worker_thread = threading.Thread(target=_worker, daemon=True)
_worker_thread.start()

def _matches(flow: http.HTTPFlow) -> bool:
    u = flow.request.pretty_url
    print(u)
    print(URL_PATTERNS)
    m = any(p.search(u) for p in URL_PATTERNS)
    return m

def _safe_json(text: str):
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None

def request(flow: http.HTTPFlow):
    ctx.log.warn(_matches(flow))
    if not CAPTURE_REQUEST or not _matches(flow):
        return
    body_text = flow.request.get_text() or ""
    tap = {
        "direction": "request",
        "time": time.time(),
        "url": flow.request.pretty_url,
        "method": flow.request.method,
        "headers": dict(flow.request.headers),
        "body_text": body_text,
        "body_json": _safe_json(body_text),
    }
    if INLINE_GATE and ctx.options.validator_url:
        try:
            resp = requests.post(ctx.options.validator_url, json=tap.get("body_json"), timeout=3)
            data = resp.json() if resp.headers.get("content-type","").startswith("application/json") else {}
            pretty_json_string = json.dumps(resp.json(), indent=4) 
            ctx.log.warn(pretty_json_string)
            verdict = data.get("ok", True)
            if not verdict:
                # flow.response = http.Response.make(
                #     422,
                #     json.dumps({"error":"request_validation_failed","details":data}),
                #     {"Content-Type": "application/json"}
                # )
                flow.response = http.Response.make(
                    422,
                    json.dumps({"error":"request_validation_failed","details":data}),
                    {"Content-Type": "application/json"}
                )
                return
        except Exception as e:
            ctx.log.warn(f"inline request validation failed: {e}")

    _q.put(tap)

def response(flow: http.HTTPFlow):
    if not CAPTURE_RESPONSE or not _matches(flow):
        return
    body_text = flow.response.get_text() or ""
    tap = {
        "direction": "response",
        "time": time.time(),
        "url": flow.request.pretty_url,
        "method": flow.request.method,
        "status": flow.response.status_code,
        "headers": dict(flow.response.headers),
        "body_text": body_text,
        "body_json": _safe_json(body_text),
    }

    if INLINE_GATE and ctx.options.validator_url:
        try:
            resp = requests.post(ctx.options.validator_url, json=tap, timeout=3)
            data = resp.json() if resp.headers.get("content-type","").startswith("application/json") else {}
            verdict = data.get("ok", True)
            if not verdict:
                flow.response = http.Response.make(
                    502,
                    json.dumps({"error":"response_validation_failed","details":data}),
                    {"Content-Type": "application/json"}
                )
                return
        except Exception as e:
            ctx.log.warn(f"inline response validation failed: {e}")

    _q.put(tap)

def done():
    _q.put(None)  # stop worker
