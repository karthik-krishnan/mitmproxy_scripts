# Usage:
#   mitmdump -s passthru_mirror_raw.py \
#     --set 'forward_base=http://127.0.0.1:9000' \
#     --set 'patterns=https?://api\\.example\\.com/.*|.*/checkout$' \
#     --set 'correlation_header=X-Correlation-Id' \
#     --set 'timeout_ms=1000'
#
# Notes:
# - Pure pass-through for the original flow (response is untouched).
# - Mirror sends the **exact original request body** (bytes), not a JSON wrapper.
# - We drop hop-by-hop headers so 'requests' can set correct values.

from mitmproxy import http, ctx
import re, uuid, requests

_PATTERNS = []

def load(loader):
    loader.add_option("forward_base", str, "", "Base URL to mirror to, e.g. http://127.0.0.1:9000")
    loader.add_option("patterns", str, r"https?://api\.example\.com/.*",
                      "Pipe-separated regex for full URLs to mirror.")
    loader.add_option("correlation_header", str, "X-Correlation-Id",
                      "Header added to the ORIGINAL outbound request (empty to disable).")
    loader.add_option("timeout_ms", int, 1000, "Mirror timeout (ms).")

def configure(updated):
    global _PATTERNS
    pats = (ctx.options.patterns or "").split("|")
    _PATTERNS = [re.compile(p.strip()) for p in pats if p.strip()]
    if not _PATTERNS:
        ctx.log.warn("No URL patterns configured; nothing will be mirrored.")

def _matches(url: str) -> bool:
    return any(p.search(url) for p in _PATTERNS)

def request(flow: http.HTTPFlow):
    # 1) Always pass through; optionally add a correlation header to ORIGINAL request
    if ctx.options.correlation_header:
        if "cid" not in flow.metadata:
            flow.metadata["cid"] = str(uuid.uuid4())
        flow.request.headers[ctx.options.correlation_header] = flow.metadata["cid"]

    ctx.log.warn('step 1')
    ctx.log.warn(ctx.options.forward_base)
    ctx.log.warn(_matches(flow.request.pretty_url));
    ctx.log.warn('step 1a')
    # 2) If URL matches, mirror the request to forward_base with the SAME method/body
    if not (ctx.options.forward_base and _matches(flow.request.pretty_url)):
        return
    ctx.log.warn('step 2')
    # Compose mirror URL: forward_base + original path (includes querystring)
    target = ctx.options.forward_base.rstrip("/") + flow.request.path

    # Copy headers, but drop hop-by-hop/connection-specific ones; 'requests' will set correct values
    drop = {
        "host","content-length","connection","proxy-connection","keep-alive",
        "transfer-encoding","te","trailer","upgrade","proxy-authorization","proxy-authenticate"
    }
    headers = {k: v for k, v in flow.request.headers.items() if k.lower() not in drop}

    # Use exact bytes from the original request body
    body = flow.request.raw_content if flow.request.raw_content is not None else flow.request.get_content()
    ctx.log.warn('step 3')
    ctx.log.warn(target)
    ctx.log.warn(flow.request.method)
    try:
        ctx.log.warn('step 4')
        requests.request(
            flow.request.method,
            target,
            headers=headers,
            data=body,
            timeout=ctx.options.timeout_ms / 1000.0,
            allow_redirects=False,
            proxies={}  # avoid looping back through this proxy
        )
    except Exception as e:
        ctx.log.warn(f"mirror failed: {e}")

def response(flow: http.HTTPFlow):
    # 3) Do nothing: the origin response goes back to the client as-is
    pass
