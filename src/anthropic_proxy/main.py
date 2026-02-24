import asyncio
import json
import logging
import threading
import time
from collections import defaultdict
from contextlib import asynccontextmanager

import httpx
import uvicorn as _uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from . import scrubber
from .config import ScrubMode, Settings
from .dashboard_html import DASHBOARD_HTML

settings = Settings()
scrubber.init(settings)

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("anthropic_proxy")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logging.getLogger("h11").setLevel(logging.WARNING)


def _fmt_bytes(n: int) -> str:
    if n >= 1_048_576:
        return f"{n / 1_048_576:.1f}MB"
    if n >= 1_024:
        return f"{n / 1_024:.1f}KB"
    return f"{n}B"


class ProxyMetrics:
    def __init__(self):
        self._lock = threading.Lock()
        self.request_count: int = 0
        self.error_count: int = 0
        self.status_codes: dict = defaultdict(int)
        self.start_time: float = time.monotonic()
        self.request_bytes_total: int = 0
        self.response_bytes_total: int = 0
        self.input_tokens_total: int = 0
        self.output_tokens_total: int = 0
        self.scrub_total: int = 0
        self.scrub_requests: int = 0

    def record_tokens(self, input_tokens: int, output_tokens: int):
        with self._lock:
            self.input_tokens_total += input_tokens
            self.output_tokens_total += output_tokens

    def record_request(self, status_code: int, error: bool = False, request_bytes: int = 0, response_bytes: int = 0):
        with self._lock:
            self.request_count += 1
            self.status_codes[str(status_code)] += 1
            if error:
                self.error_count += 1
            self.request_bytes_total += request_bytes
            self.response_bytes_total += response_bytes

    def snapshot(self) -> dict:
        with self._lock:
            uptime = time.monotonic() - self.start_time
            total = self.request_count
            errors = self.error_count
            return {
                "uptime_seconds": round(uptime, 2),
                "request_count": total,
                "error_count": errors,
                "error_rate": round(errors / total, 4) if total > 0 else 0.0,
                "status_codes": dict(self.status_codes),
                "active_requests": _active_requests,
                "request_bytes_total": self.request_bytes_total,
                "response_bytes_total": self.response_bytes_total,
                "input_tokens_total": self.input_tokens_total,
                "output_tokens_total": self.output_tokens_total,
                "scrub_total": self.scrub_total,
                "scrub_requests": self.scrub_requests,
            }


metrics = ProxyMetrics()

_active_requests: int = 0
_active_requests_lock = asyncio.Lock()

_client: httpx.AsyncClient | None = None

# ---------------------------------------------------------------------------
# Minimal dashboard sub-app (served on plain HTTP port)
# ---------------------------------------------------------------------------

dashboard_app = FastAPI(docs_url=None, redoc_url=None)


@dashboard_app.get("/dashboard", response_class=HTMLResponse)
async def _dashboard():
    return HTMLResponse(content=DASHBOARD_HTML)


@dashboard_app.get("/metrics/stream")
async def _metrics_stream():
    async def event_generator():
        while True:
            snap = metrics.snapshot()
            yield f"data: {json.dumps(snap)}\n\n"
            await asyncio.sleep(1.5)

    return StreamingResponse(
        content=event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ---------------------------------------------------------------------------
# Lifespan: start dashboard HTTP server, tear down on shutdown
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: ensure the httpx client is initialised and launch the
    # plain-HTTP dashboard server as a background asyncio task.
    await get_client()

    dashboard_config = _uvicorn.Config(
        app=dashboard_app,
        host=settings.host,
        port=settings.dashboard_port,
        log_level=settings.log_level.lower(),
    )
    dashboard_server = _uvicorn.Server(config=dashboard_config)

    async def _run_dashboard():
        try:
            await dashboard_server.serve()
        except (SystemExit, Exception) as exc:
            logger.warning("Dashboard HTTP server stopped: %s", exc)

    dashboard_task = asyncio.create_task(_run_dashboard())
    logger.info(
        "Dashboard HTTP server starting on http://%s:%d",
        settings.host,
        settings.dashboard_port,
    )

    yield  # application is running

    # Shutdown: drain active proxy requests, close the httpx client, then
    # cancel the dashboard background task.
    global _client
    deadline = time.monotonic() + settings.shutdown_timeout
    while _active_requests > 0 and time.monotonic() < deadline:
        await asyncio.sleep(0.1)
    if _active_requests > 0:
        logger.warning("Shutdown: %d active requests did not drain in time", _active_requests)
    if _client and not _client.is_closed:
        await _client.aclose()

    dashboard_task.cancel()
    try:
        await dashboard_task
    except asyncio.CancelledError:
        pass


FORWARD_HEADERS = {
    "authorization",
    "content-type",
    "anthropic-version",
    "anthropic-beta",
    "x-api-key",
    "accept",
    "user-agent",
}


async def get_client() -> httpx.AsyncClient:
    global _client
    if _client is None or _client.is_closed:
        _client = httpx.AsyncClient(
            base_url=settings.upstream_base_url,
            timeout=httpx.Timeout(
                connect=settings.upstream_connect_timeout,
                read=settings.upstream_read_timeout,
                write=settings.upstream_write_timeout,
                pool=settings.upstream_pool_timeout,
            ),
            http2=True,
            follow_redirects=False,
            limits=httpx.Limits(
                max_connections=settings.upstream_max_connections,
                max_keepalive_connections=settings.upstream_max_keepalive_connections,
            ),
        )
    return _client


app = FastAPI(title="Anthropic Proxy", docs_url=None, redoc_url=None, lifespan=lifespan)


def build_upstream_headers(request: Request) -> dict[str, str]:
    headers = {}
    for key, value in request.headers.items():
        lower_key = key.lower()
        if lower_key in FORWARD_HEADERS or lower_key.startswith("anthropic-"):
            headers[key] = value
    return headers


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/metrics")
async def get_metrics():
    return metrics.snapshot()


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard():
    return HTMLResponse(content=DASHBOARD_HTML)


@app.get("/metrics/stream")
async def metrics_stream():
    async def event_generator():
        while True:
            snap = metrics.snapshot()
            yield f"data: {json.dumps(snap)}\n\n"
            await asyncio.sleep(1.5)

    return StreamingResponse(
        content=event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.api_route(
    "/{path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
)
async def proxy(request: Request, path: str):
    global _active_requests
    async with _active_requests_lock:
        _active_requests += 1
    try:
        return await _proxy_inner(request, path)
    finally:
        async with _active_requests_lock:
            _active_requests -= 1


_RETRY_DELAYS = [1.0, 2.0, 4.0]


def _extract_tokens_from_chunks(chunks: list[bytes]) -> tuple[int, int]:
    try:
        text = b"".join(chunks).decode("utf-8")
        input_tokens = 0
        output_tokens = 0
        # Try to parse as SSE stream
        parsed_sse = False
        for line in text.splitlines():
            if not line.startswith("data: "):
                continue
            try:
                payload = json.loads(line[len("data: "):])
            except (json.JSONDecodeError, ValueError):
                continue
            parsed_sse = True
            event_type = payload.get("type")
            if event_type == "message_start":
                usage = payload.get("message", {}).get("usage", {})
                if not input_tokens:
                    input_tokens = payload["message"]["usage"].get("input_tokens", 0)
            elif event_type == "message_delta":
                usage = payload.get("usage", {})
                output_tokens += usage.get("output_tokens", 0)
        if parsed_sse:
            return (input_tokens, output_tokens)
        # Fall back to plain JSON
        payload = json.loads(text)
        usage = payload.get("usage", {})
        return (usage.get("input_tokens", 0), usage.get("output_tokens", 0))
    except Exception as e:
        logger.debug("token extraction failed: %s", e)
        return (0, 0)


async def _proxy_inner(request: Request, path: str):
    start_time = time.monotonic()
    client = await get_client()
    upstream_url = f"/{path}"
    upstream_headers = build_upstream_headers(request)
    body = await request.body()
    request_bytes = len(body)

    # Scrub secrets before forwarding
    if settings.scrub_mode != ScrubMode.OFF and request.method == "POST":
        body, scrub_counts = scrubber.scrub(body)
        if scrub_counts:
            metrics.scrub_total += sum(scrub_counts.values())
            metrics.scrub_requests += 1
            if settings.log_requests:
                logger.info(
                    "scrubbed %d items (%s) from %s",
                    sum(scrub_counts.values()),
                    ", ".join(f"{k}={v}" for k, v in scrub_counts.items()),
                    upstream_url,
                )

    if settings.log_requests and path != "health":
        logger.info(
            "-> %s %s (auth=%s)",
            request.method,
            upstream_url,
            "authorization" in {k.lower() for k in upstream_headers},
        )

    try:
        upstream_response = None
        for attempt in range(len(_RETRY_DELAYS) + 1):
            upstream_request = client.build_request(
                method=request.method,
                url=upstream_url,
                headers=upstream_headers,
                content=body,
                params=dict(request.query_params),
            )
            upstream_response = await client.send(upstream_request, stream=True)
            if upstream_response.status_code == 529 and attempt < len(_RETRY_DELAYS):
                await upstream_response.aclose()
                delay = _RETRY_DELAYS[attempt]
                logger.warning(
                    "upstream 529 (attempt %d/%d), retrying in %.1fs",
                    attempt + 1,
                    len(_RETRY_DELAYS),
                    delay,
                )
                await asyncio.sleep(delay)
            else:
                break

        response_headers = {}
        for key, value in upstream_response.headers.items():
            if key.lower() not in (
                "transfer-encoding",
                "connection",
                "keep-alive",
                "content-length",
            ):
                response_headers[key] = value

        async def stream_response():
            response_bytes = 0
            chunks: list[bytes] = []
            _chunks_size = 0
            _MAX_TOKEN_BUFFER = 1 * 1024 * 1024  # 1MB
            try:
                async for chunk in upstream_response.aiter_bytes():
                    yield chunk
                    response_bytes += len(chunk)
                    if _chunks_size < _MAX_TOKEN_BUFFER:
                        chunks.append(chunk)
                        _chunks_size += len(chunk)
            finally:
                await upstream_response.aclose()
                elapsed = time.monotonic() - start_time
                status_code = upstream_response.status_code
                metrics.record_request(status_code, request_bytes=request_bytes, response_bytes=response_bytes)
                input_tok, output_tok = _extract_tokens_from_chunks(chunks)
                metrics.record_tokens(input_tok, output_tok)
                flow_info = f"req={_fmt_bytes(request_bytes)} res={_fmt_bytes(response_bytes)}"
                if input_tok or output_tok:
                    flow_info += f" in={input_tok}tok out={output_tok}tok"
                if path != "health":
                    if elapsed > settings.log_slow_threshold:
                        logger.warning(
                            "SLOW: <- %s %s %d (%.2fs) %s",
                            request.method,
                            upstream_url,
                            status_code,
                            elapsed,
                            flow_info,
                        )
                    elif status_code >= 400:
                        logger.error(
                            "<- %s %s %d (%.2fs) %s",
                            request.method,
                            upstream_url,
                            status_code,
                            elapsed,
                            flow_info,
                        )
                    elif settings.log_requests:
                        logger.info(
                            "<- %s %s %d (%.2fs) %s",
                            request.method,
                            upstream_url,
                            status_code,
                            elapsed,
                            flow_info,
                        )

        return StreamingResponse(
            content=stream_response(),
            status_code=upstream_response.status_code,
            headers=response_headers,
            media_type=upstream_response.headers.get("content-type"),
        )

    except httpx.ConnectError as e:
        logger.error("upstream connect error: %s", e)
        metrics.record_request(502, error=True)
        return JSONResponse(
            status_code=502,
            content={"error": "Failed to connect to upstream API"},
        )
    except httpx.TimeoutException as e:
        logger.error("upstream timeout: %s", e)
        metrics.record_request(504, error=True)
        return JSONResponse(
            status_code=504,
            content={"error": "Upstream API timeout"},
        )
    except httpx.PoolTimeout as e:
        logger.error("upstream pool timeout: %s", e)
        metrics.record_request(503, error=True)
        return JSONResponse(status_code=503, content={"error": "Service temporarily unavailable"})
    except httpx.RemoteProtocolError as e:
        logger.error("upstream protocol error: %s", e)
        metrics.record_request(502, error=True)
        return JSONResponse(status_code=502, content={"error": "Bad response from upstream"})
    except httpx.HTTPError as e:
        logger.error("upstream error %s: %s", type(e).__name__, e)
        metrics.record_request(502, error=True)
        return JSONResponse(status_code=502, content={"error": "Upstream API error"})
