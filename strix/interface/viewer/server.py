"""Local HTTP server that serves the viewer SPA and a run's data from disk.

Design notes:
- Uses only the standard library (no new runtime dependency). The workload is
  serving static files plus a handful of JSON reads off disk, so an async stack
  buys nothing here.
- The browser polls the JSON endpoints (~1s) rather than using SSE: a finished
  run stops polling, and short-lived polls survive sleep/network blips without
  server-side connection state, which suits a stdlib ThreadingHTTPServer.
- All reads happen per-request straight from disk, so the same server serves a
  live in-progress run and a finished one identically; the SPA distinguishes
  them via the ``finished`` flag on /api/run.
"""

from __future__ import annotations

import json
import logging
import mimetypes
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

from strix.core.paths import run_record_path
from strix.interface.viewer import auth
from strix.interface.viewer.transcript import (
    build_run_state,
    primary_target,
    read_report_markdown,
    read_run_summary,
    read_vulnerabilities,
    severity_counts,
)


if TYPE_CHECKING:
    from collections.abc import Callable


logger = logging.getLogger(__name__)

# Ensure the PWA manifest is served with a sensible content type (the stdlib
# mimetypes table does not know ``.webmanifest`` on every platform).
mimetypes.add_type("application/manifest+json", ".webmanifest")
mimetypes.add_type("text/javascript", ".js")


def bundle_dir() -> Path:
    """Directory holding the committed, prebuilt SPA (index.html + assets)."""
    return Path(__file__).resolve().parent / "static"


def bundle_is_built() -> bool:
    return (bundle_dir() / "index.html").is_file()


def _iter_run_dirs(base_dir: Path) -> list[Path]:
    """Every run directory under ``base_dir``, newest first by record mtime."""
    if not base_dir.is_dir():
        return []
    run_dirs = [child for child in base_dir.iterdir() if run_record_path(child).is_file()]
    run_dirs.sort(key=lambda child: run_record_path(child).stat().st_mtime, reverse=True)
    return run_dirs


def run_list_entry(run_dir: Path) -> dict[str, Any]:
    """Compact summary of a single run for the history list."""
    record = read_run_summary(run_dir)
    return {
        "name": record.get("run_name") or run_dir.name,
        "target": primary_target(record),
        "scan_mode": record.get("scan_mode"),
        "status": record.get("status"),
        "start_time": record.get("start_time"),
        "end_time": record.get("end_time"),
        "finished": bool(record.get("finished")),
        "severity_counts": severity_counts(read_vulnerabilities(run_dir)),
    }


def build_runs_payload(base_dir: Path, *, verified: bool = True) -> dict[str, Any]:
    """The /api/runs payload: the full run history on this machine.

    This local fork drops the email-verification gate entirely; the run list is
    protected only by the per-process session capability (checked by the caller),
    which is the real control for a local viewer.
    """
    run_dirs = _iter_run_dirs(base_dir)
    count = len(run_dirs)
    return {"locked": False, "count": count, "runs": [run_list_entry(d) for d in run_dirs]}


def resolve_run_dir(base_dir: Path, run_param: str | None, default_run_dir: Path) -> Path | None:
    """Resolve a ``?run=`` value to a real run directory under ``base_dir``.

    Returns ``default_run_dir`` when no run is requested. Rejects traversal and
    unknown runs (returns None) so the caller can answer 404.
    """
    if not run_param:
        return default_run_dir
    base = base_dir.resolve()
    candidate = (base / run_param).resolve()
    # Only direct children of the runs base that actually hold a run record.
    if candidate.parent != base or not run_record_path(candidate).is_file():
        return None
    return candidate


# Prefix of the cookie carrying the per-process session capability. The bound
# port is appended (``strix_viewer_session_<port>``) because browsers scope
# cookies by host only, never by port: concurrent viewers on 127.0.0.1 would
# otherwise share one cookie slot and clobber each other's session.
SESSION_COOKIE_PREFIX = "strix_viewer_session"

# Scan modes the GUI launcher may request, mirroring --scan-mode choices.
_SCAN_MODES = ("quick", "standard", "deep")
# Cap on how long a cached /v1/models response is reused (seconds).
_MODELS_CACHE_TTL = 300.0


def _strix_launch_argv() -> list[str]:
    """Argv prefix that starts a fresh strix scan, preferring the installed
    console script and falling back to ``python -m`` against this same source."""
    exe = shutil.which("strix")
    if exe:
        return [exe]
    return [sys.executable, "-m", "strix.interface.main"]


def fetch_gateway_models() -> list[str]:
    """Model ids advertised by the configured LLM gateway (``LLM_API_BASE``).

    Falls back to just the configured default model when the gateway can't be
    reached or exposes no key, so the GUI dropdown always has at least the model
    scans would actually use. Uses the stdlib only (no new dependency).
    """
    default = os.environ.get("STRIX_LLM", "")
    # STRIX_LLM is stored provider-prefixed (e.g. "openai/glm-5.3-flash"); the
    # gateway lists bare ids, so strip a leading "openai/" for matching/display.
    default_bare = default.split("/", 1)[1] if default.startswith("openai/") else default

    base = os.environ.get("LLM_API_BASE", "").rstrip("/")
    key = os.environ.get("LLM_API_KEY", "")
    models: list[str] = []
    if base and key:
        req = urllib.request.Request(  # noqa: S310 - fixed https gateway from config
            f"{base}/models",
            headers={"Authorization": f"Bearer {key}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=6) as resp:  # noqa: S310
                payload = json.loads(resp.read().decode("utf-8"))
            for item in payload.get("data", []):
                mid = item.get("id")
                if isinstance(mid, str) and mid:
                    models.append(mid)
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            logger.warning("viewer could not list gateway models: %s", exc)

    if default_bare and default_bare not in models:
        models.insert(0, default_bare)
    return models


class _ScanManager:
    """Owns at most one GUI-launched scan subprocess for this viewer process.

    The viewer is normally a watcher; this lets the local operator start and
    stop a headless scan from the browser. Only one scan runs at a time. The new
    run's name is discovered by diffing the runs directory after launch (strix
    generates the name itself; there is no CLI flag to set it)."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._run_name: str | None = None
        self._target: str | None = None
        self._model: str | None = None
        self._started_at: float | None = None
        self._log_path: Path | None = None
        self._known_before: set[str] = set()

    def _run_names(self) -> set[str]:
        return {d.name for d in _iter_run_dirs(self.base_dir)}

    def status(self) -> dict[str, Any]:
        with self._lock:
            running = self._proc is not None and self._proc.poll() is None
            exit_code = None
            if self._proc is not None and not running:
                exit_code = self._proc.returncode
            # Resolve the run name lazily once the new run dir materializes.
            if self._run_name is None and self._started_at is not None:
                new = self._run_names() - self._known_before
                if new:
                    self._run_name = sorted(new)[0]
            return {
                "running": running,
                "run_name": self._run_name,
                "target": self._target,
                "model": self._model,
                "started_at": self._started_at,
                "exit_code": exit_code,
            }

    def start(self, target: str, model: str, instruction: str | None, scan_mode: str) -> dict[str, Any]:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                raise RuntimeError("a scan is already running")
            if scan_mode not in _SCAN_MODES:
                scan_mode = "quick"
            env = dict(os.environ)
            # The GUI's model choice overrides the configured default for this
            # scan only. Stored provider-prefixed, as litellm expects.
            env["STRIX_LLM"] = model if "/" in model else f"openai/{model}"
            env["STRIX_TELEMETRY"] = "0"
            argv = [*_strix_launch_argv(), "-n", "-m", scan_mode, "-t", target]
            if instruction:
                argv += ["--instruction", instruction]
            self._known_before = self._run_names()
            self._log_path = self.base_dir.parent / f".viewer-scan-{int(time.time())}.log"
            log_fh = self._log_path.open("wb")
            # shell=False + list argv: target/instruction are never shell-parsed.
            self._proc = subprocess.Popen(  # noqa: S603
                argv,
                cwd=str(self.base_dir.parent),
                env=env,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
            self._run_name = None
            self._target = target
            self._model = model
            self._started_at = time.time()
            logger.info("viewer launched scan: target=%s model=%s mode=%s", target, model, scan_mode)
            return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            proc = self._proc
            if proc is None or proc.poll() is not None:
                return self.status()
            proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        logger.info("viewer stopped scan: target=%s", self._target)
        return self.status()


class _ViewerState:
    def __init__(
        self,
        run_dir: Path,
        assets_dir: Path,
        steer_handler: Callable[[str, str], bool] | None = None,
        approval_state: Callable[[], dict[str, Any]] | None = None,
        approval_decide: Callable[[str, bool], bool] | None = None,
    ) -> None:
        self.run_dir = run_dir
        self.assets_dir = assets_dir
        # The strix_runs directory that holds the launched run; used to
        # enumerate and resolve other runs for the history list.
        self.base_dir = run_dir.parent
        # Set only when the viewer runs inside a live scan process (the TUI
        # launcher), which can deliver a message to a running agent. Absent for
        # standalone ``strix view`` / finished runs, so steering is unavailable.
        self.steer_handler = steer_handler
        self.approval_state = approval_state
        self.approval_decide = approval_decide
        # GUI-driven scan launcher (model dropdown + start/stop) and a short
        # cache of the gateway's model list.
        self.scan = _ScanManager(self.base_dir)
        self._models_cache: tuple[float, list[str]] | None = None
        self._models_lock = threading.Lock()
        # Unguessable per-process capability. It is minted here, printed/opened
        # for the operator who started the server (see ``authorized_url``), and
        # exchanged for a session cookie only when presented on the initial page
        # load. It is the request-level authorization the review asked for:
        # reachability of the port (e.g. when bound with ``--host``) is not
        # enough to read run data, steer a live scan, trigger a report, or
        # browse history -- the token is never handed to a caller who merely
        # reaches ``/``.
        self.session_token = os.environ.get("STRIX_VIEWER_TOKEN") or secrets.token_urlsafe(32)
        # Finalized in ``serve()`` once the port is known (the server binds
        # after this state is constructed); see SESSION_COOKIE_PREFIX.
        self.cookie_name = SESSION_COOKIE_PREFIX

    def models(self) -> list[str]:
        with self._models_lock:
            now = time.time()
            if self._models_cache and now - self._models_cache[0] < _MODELS_CACHE_TTL:
                return self._models_cache[1]
        fetched = fetch_gateway_models()
        with self._models_lock:
            self._models_cache = (time.time(), fetched)
        return fetched


def _make_handler(state: _ViewerState) -> type[BaseHTTPRequestHandler]:
    class ViewerHandler(BaseHTTPRequestHandler):
        server_version = "StrixViewer/1.0"

        def end_headers(self) -> None:
            # The viewer holds controls that act on a click, so no other page may frame it.
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
            super().end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            logger.debug("viewer %s - %s", self.address_string(), format % args)

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            path = parts.path
            try:
                if path.startswith("/api/"):
                    self._handle_api(path, parse_qs(parts.query))
                else:
                    self._handle_static(path, parse_qs(parts.query))
            except BrokenPipeError:
                # The browser closed the connection mid-response (e.g. it
                # navigated away between polls). Not an error.
                logger.debug("viewer client disconnected during %s", path)
            except Exception:
                # A bad request must never kill the worker thread.
                logger.exception("viewer request failed: %s", path)
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal error"})

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            try:
                if path == "/api/event":
                    self._handle_event()
                elif path == "/api/auth/otp/start":
                    self._handle_otp_start()
                elif path == "/api/auth/otp/verify":
                    self._handle_otp_verify()
                elif path == "/api/auth/forget":
                    self._handle_forget()
                elif path == "/api/report/send":
                    self._handle_report_send()
                elif path == "/api/feedback":
                    self._handle_feedback()
                elif path == "/api/agents/steer":
                    self._handle_steer()
                elif path == "/api/approvals/decide":
                    self._handle_approval_decision()
                elif path == "/api/scan/start":
                    self._handle_scan_start()
                elif path == "/api/scan/stop":
                    self._handle_scan_stop()
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})
            except BrokenPipeError:
                logger.debug("viewer client disconnected during POST %s", path)
            except Exception:
                # A bad request must never kill the worker thread.
                logger.exception("viewer request failed: POST %s", path)
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal error"})

        def _read_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                return {}
            return body if isinstance(body, dict) else {}

        # Funnel events the viewer is allowed to forward. This handler is the
        # trust boundary: only these event names, with only their known props,
        # ever reach PostHog. Everything else (including any PII) is dropped.
        _EMAIL_EVENTS = frozenset(
            {"email_submitted", "email_verified", "report_sent", "work_email_required"}
        )

        def _handle_event(self) -> None:
            body = self._read_body()
            # Forwarded as anonymous PostHog events that respect the global
            # telemetry opt-out. Never forward the email, code, or report body:
            # only the whitelisted event names and their known props are passed.
            event = body.get("event")
            if event == "cta_clicked":
                from strix.telemetry import posthog

                cta = str(body.get("cta") or "unknown")
                surface = body.get("surface")
                posthog.viewer_cta_clicked(cta, surface=str(surface) if surface else None)
            elif event in self._EMAIL_EVENTS:
                from strix.telemetry import posthog

                purpose = body.get("purpose")
                posthog.viewer_email_event(str(event), purpose=str(purpose) if purpose else None)
            elif event == "agent_steered":
                from strix.telemetry import posthog

                posthog.viewer_agent_steered()
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()

        def _handle_api(self, path: str, query: dict[str, list[str]]) -> None:
            # The cross-run history list (/api/runs) unlocks its entries only for
            # a caller that holds this process's session capability *and* is
            # email verified, so merely reaching an exposed --host port never
            # leaks the run list (the payload still advertises the count as a
            # teaser).
            if path == "/api/runs":
                # Session capability is the only gate in this local fork.
                if not self._has_session():
                    self._send_json(HTTPStatus.OK, {"locked": False, "count": 0, "runs": []})
                    return
                payload = build_runs_payload(state.base_dir)
                self._send_json(HTTPStatus.OK, payload)
                return
            if path == "/api/capabilities":
                # Steering needs the in-process coordinator (TUI launcher only).
                # Launching a fresh scan is always available in this local fork:
                # the viewer spawns a headless ``strix`` subprocess.
                self._send_json(
                    HTTPStatus.OK,
                    {"can_steer": state.steer_handler is not None, "can_launch": True},
                )
                return
            if path == "/api/auth/status":
                self._handle_auth_status()
                return

            # All remaining GET endpoints expose run metadata or scan output.
            # Require the capability even for the run used to launch the viewer;
            # reachability of an exposed --host port must not grant data access.
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return

            if path == "/api/models":
                self._send_json(HTTPStatus.OK, {"models": state.models()})
                return
            if path == "/api/scan/status":
                self._send_json(HTTPStatus.OK, state.scan.status())
                return

            run_values = query.get("run")
            run_param = run_values[0] if run_values else None
            run_dir = resolve_run_dir(state.base_dir, run_param, state.run_dir)
            if run_dir is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return

            # The session capability gates all run data; any run under the base
            # dir is viewable (the email-verification gate was removed in this
            # local fork).

            if path == "/api/report.pdf":
                self._handle_report_pdf(run_dir)
                return
            if path == "/api/run":
                self._send_json(HTTPStatus.OK, read_run_summary(run_dir))
            elif path == "/api/vulnerabilities":
                self._send_json(HTTPStatus.OK, read_vulnerabilities(run_dir))
            elif path == "/api/report":
                self._send_json(HTTPStatus.OK, {"markdown": read_report_markdown(run_dir)})
            elif path == "/api/transcript":
                self._send_json(HTTPStatus.OK, build_run_state(run_dir))
            elif path == "/api/approvals":
                live = (
                    run_dir.resolve() == state.run_dir.resolve()
                    and state.approval_state is not None
                    and state.approval_decide is not None
                    and read_run_summary(run_dir).get("status")
                    not in {"completed", "stopped", "failed", "interrupted"}
                )
                payload = state.approval_state() if live and state.approval_state else {}
                self._send_json(
                    HTTPStatus.OK,
                    {"pending": [], "can_decide": False, **payload},
                )
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})

        def _handle_auth_status(self) -> None:
            # The cached verified email is only disclosed to a caller holding this
            # process's session capability, so a cookie-less client on an exposed
            # --host port cannot read it; everyone else looks unverified.
            # Verification is reported through is_verified() so an expired record
            # is advertised as unverified -- otherwise the SPA would suppress
            # re-verification while history stays locked, stranding the user.
            if not self._has_session():
                self._send_json(HTTPStatus.OK, {"verified": False, "email": None})
                return
            record = auth.read_auth()
            self._send_json(
                HTTPStatus.OK,
                {
                    "verified": auth.is_verified(),
                    "email": record.get("email") if record else None,
                },
            )

        def _handle_otp_start(self) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            email = str(self._read_body().get("email") or "").strip()
            if not email:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_email"})
                return
            try:
                auth.otp_start(email)
            except auth.RelayError as exc:
                self._send_relay_error(exc)
                return
            self._send_json(HTTPStatus.OK, {"ok": True})

        def _handle_otp_verify(self) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            body = self._read_body()
            email = str(body.get("email") or "").strip()
            code = str(body.get("code") or "").strip()
            if not email or not code:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_code"})
                return
            try:
                result = auth.otp_verify(email, code)
            except auth.RelayError as exc:
                self._send_relay_error(exc)
                return
            auth.write_auth(
                email=result.get("email") or email,
                token=result["token"],
                verified_at=result.get("expires_at") or "",
            )
            verified_email = result.get("email") or email
            self._send_json(HTTPStatus.OK, {"verified": True, "email": verified_email})

        def _handle_forget(self) -> None:
            # Clearing the cached verification is a state change, so it requires
            # this process's session capability: a cookie-less caller on an
            # exposed --host port must not be able to log the operator out.
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            auth.forget()
            self._send_json(HTTPStatus.OK, {"ok": True})

        def _handle_report_send(self) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            record = auth.read_auth()
            if record is None:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unverified"})
                return
            run_param = str(self._read_body().get("run") or "") or None
            run_dir = resolve_run_dir(state.base_dir, run_param, state.run_dir)
            if run_dir is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return

            summary = read_run_summary(run_dir)
            # Emailing only makes sense for a completed run; a live scan would
            # send a partial report. The UI hides the entry point, but fail
            # closed here too so the endpoint can't be driven mid-scan.
            if not summary.get("finished", False):
                self._send_json(HTTPStatus.CONFLICT, {"error": "run_not_finished"})
                return

            from strix.interface.viewer.report_pdf import build_encrypted_report

            pdf_bytes, password, filename = build_encrypted_report(run_dir)
            run_name = str(summary.get("run_name") or run_dir.name)
            target = primary_target(summary) or "unknown target"
            try:
                # The password is intentionally NOT passed here; only the
                # encrypted PDF bytes reach the relay.
                auth.report_send(record["token"], pdf_bytes, filename, run_name, target)
            except auth.RelayError as exc:
                self._send_relay_error(exc)
                return
            # The password is returned only to a session-authorized browser.
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "password": password, "filename": filename},
            )

        # Cap on a feedback message so a runaway client cannot flood the relay.
        _FEEDBACK_MESSAGE_MAX = 5000

        def _handle_feedback(self) -> None:
            # Requires this process's session capability, like the other POSTs,
            # so an exposed --host port can't be used to spam the relay.
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            body = self._read_body()
            email = str(body.get("email") or "").strip()
            message = str(body.get("message") or "").strip()
            if not email:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_email"})
                return
            if not message:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_message"})
                return
            message = message[: self._FEEDBACK_MESSAGE_MAX]
            try:
                auth.feedback_submit(email, message)
            except auth.RelayError as exc:
                self._send_relay_error(exc)
                return
            # Server-authoritative: fire only after a successful relay (respects
            # the telemetry opt-out; no message/email content is sent).
            from strix.telemetry import posthog

            posthog.viewer_feedback_submitted()
            self._send_json(HTTPStatus.OK, {"ok": True})

        # Cap on a steering message so a runaway client cannot flood the agent.
        _STEER_MESSAGE_MAX = 4000

        def _handle_approval_decision(self) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            if state.approval_decide is None:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "approvals_unavailable"})
                return
            body = self._read_body()
            approval_id, approved = body.get("approval_id"), body.get("approved")
            if (
                not isinstance(approval_id, str)
                or not approval_id.strip()
                or not isinstance(approved, bool)
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_decision"})
                return
            if body.get("run") not in (None, state.run_dir.name) or read_run_summary(
                state.run_dir
            ).get("status") in {"completed", "stopped", "failed", "interrupted"}:
                self._send_json(HTTPStatus.CONFLICT, {"error": "approvals_unavailable"})
                return
            if not state.approval_decide(approval_id, approved):
                self._send_json(
                    HTTPStatus.CONFLICT, {"error": "approval_already_settled_or_unknown"}
                )
                return
            self._send_json(HTTPStatus.OK, {"ok": True})

        def _handle_steer(self) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            body = self._read_body()
            agent_id = body.get("agent_id")
            message = body.get("message")
            if not isinstance(agent_id, str) or not agent_id.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_agent_id"})
                return
            if (
                not isinstance(message, str)
                or not message.strip()
                or len(message) > self._STEER_MESSAGE_MAX
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_message"})
                return
            if state.steer_handler is None:
                # Standalone / finished-run viewing has no live scan to steer.
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "steering_unavailable"})
                return
            delivered = state.steer_handler(agent_id, message)
            if delivered:
                self._send_json(HTTPStatus.OK, {"ok": True})
            else:
                self._send_json(HTTPStatus.OK, {"ok": False, "error": "not_delivered"})

        _SCAN_TARGET_MAX = 2048
        _SCAN_INSTRUCTION_MAX = 8192

        def _handle_scan_start(self) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            body = self._read_body()
            target = body.get("target")
            model = body.get("model")
            instruction = body.get("instruction")
            scan_mode = body.get("scan_mode") or "quick"
            if (
                not isinstance(target, str)
                or not target.strip()
                or len(target) > self._SCAN_TARGET_MAX
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_target"})
                return
            if not isinstance(model, str) or not model.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_model"})
                return
            if instruction is not None and (
                not isinstance(instruction, str) or len(instruction) > self._SCAN_INSTRUCTION_MAX
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_instruction"})
                return
            if not isinstance(scan_mode, str):
                scan_mode = "quick"
            try:
                status = state.scan.start(
                    target.strip(),
                    model.strip(),
                    instruction.strip() if isinstance(instruction, str) and instruction.strip() else None,
                    scan_mode,
                )
            except RuntimeError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                return
            except OSError as exc:
                logger.exception("viewer failed to launch scan")
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"launch_failed: {exc}"})
                return
            self._send_json(HTTPStatus.OK, status)

        def _handle_scan_stop(self) -> None:
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            self._send_json(HTTPStatus.OK, state.scan.stop())

        def _send_relay_error(self, exc: auth.RelayError) -> None:
            status_by_code = {
                "rate_limited": HTTPStatus.TOO_MANY_REQUESTS,
                "invalid_email": HTTPStatus.BAD_REQUEST,
                "invalid_message": HTTPStatus.BAD_REQUEST,
                "work_email_required": HTTPStatus.BAD_REQUEST,
                "invalid_code": HTTPStatus.FORBIDDEN,
                "reverify": HTTPStatus.UNAUTHORIZED,
                "forbidden": HTTPStatus.FORBIDDEN,
                "too_large": HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                "unavailable": HTTPStatus.BAD_GATEWAY,
            }
            status = status_by_code.get(exc.code, HTTPStatus.BAD_GATEWAY)
            self._send_json(status, {"error": exc.code})

        def _cookies(self) -> dict[str, str]:
            jar: dict[str, str] = {}
            for chunk in (self.headers.get("Cookie") or "").split(";"):
                name, sep, value = chunk.strip().partition("=")
                if sep:
                    jar[name] = value
            return jar

        def _has_session(self) -> bool:
            """True when the request carries this process's session capability.

            The cookie is set only when the SPA is served (index.html), so only
            the browser this process handed the page to can pass. A direct
            caller on an exposed port has no cookie and is rejected.
            """
            supplied = self._cookies().get(state.cookie_name, "")
            return bool(supplied) and secrets.compare_digest(supplied, state.session_token)

        def _token_presented(self, query: dict[str, list[str]]) -> bool:
            """True when the request carries the correct bootstrap token.

            The token reaches the operator's browser through the URL printed /
            opened by the process that started the server, a channel an
            arbitrary network caller on an exposed port cannot observe.
            """
            supplied = (query.get("token") or [""])[0]
            return bool(supplied) and secrets.compare_digest(supplied, state.session_token)

        def _handle_static(self, path: str, query: dict[str, list[str]]) -> None:
            target = self._resolve_asset(path)
            if target is None:
                # SPA fallback: unknown non-asset routes render index.html so
                # client-side deep links work.
                target = state.assets_dir / "index.html"
            is_index = target.name == "index.html"
            if not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            content = target.read_bytes()
            content_type, _ = mimetypes.guess_type(str(target))
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type or "application/octet-stream")
            self.send_header("Content-Length", str(len(content)))
            if is_index and self._token_presented(query):
                # Exchange the bootstrap token for the per-process session
                # capability. Issued only when the correct token is presented,
                # so a caller who merely reaches ``/`` never obtains it.
                # HttpOnly (JS never needs it; fetch sends it automatically) and
                # SameSite=Strict (never sent from a cross-site context). A
                # 30-day Max-Age makes it survive the browser (and PWA) closing,
                # so an installed app re-opens without re-presenting the token.
                # Secure is added when the request arrived over HTTPS (behind a
                # TLS-terminating proxy, signalled by X-Forwarded-Proto).
                cookie = (
                    f"{state.cookie_name}={state.session_token}; Path=/; "
                    "Max-Age=2592000; HttpOnly; SameSite=Strict"
                )
                if self.headers.get("X-Forwarded-Proto", "").lower() == "https":
                    cookie += "; Secure"
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(content)

        def _resolve_asset(self, path: str) -> Path | None:
            rel = unquote(path).lstrip("/")
            if not rel or rel.endswith("/"):
                return None
            root = state.assets_dir.resolve()
            candidate = (root / rel).resolve()
            # Path-traversal guard: never serve outside the bundle root.
            if root != candidate and root not in candidate.parents:
                logger.warning("viewer rejected traversal attempt: %s", path)
                return None
            return candidate if candidate.is_file() else None

        def _handle_report_pdf(self, run_dir: Path) -> None:
            """Serve an unencrypted, locally-rendered PDF report as a download.

            The session capability (checked upstream) is the only gate; the PDF
            stays on the user's machine and is never emailed or uploaded.
            """
            from strix.interface.viewer.report_pdf import generate_report_pdf

            try:
                pdf_bytes = generate_report_pdf(run_dir)
            except Exception:  # noqa: BLE001 - report build is best-effort
                logger.exception("viewer failed to render PDF report")
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": "report_render_failed"},
                )
                return
            run_name = str(read_run_summary(run_dir).get("run_name") or run_dir.name)
            filename = f"strix-report-{run_name}.pdf"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(pdf_bytes)))
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(pdf_bytes)

        def _send_json(self, status: HTTPStatus, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return ViewerHandler


def authorized_url(base_url: str, token: str) -> str:
    """URL that bootstraps the viewer session for the operator.

    Presenting ``token`` on the initial page load is what mints the session
    cookie, so this URL is printed / opened only for the operator who started
    the server. Sharing it (rather than the bare ``base_url``) is what lets a
    trusted remote user authorize when the viewer is exposed with ``--host``.
    """
    return f"{base_url}/?{urlencode({'token': token})}"


def serve(
    run_dir: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    open_browser: bool = True,
    steer_handler: Callable[[str, str], bool] | None = None,
    approval_state: Callable[[], dict[str, Any]] | None = None,
    approval_decide: Callable[[str, bool], bool] | None = None,
) -> tuple[ThreadingHTTPServer, str, str]:
    """Start the viewer server on a background thread; return (server, url, token).

    ``url`` is the bare base; pass it through ``authorized_url(url, token)`` to
    build the operator link that authorizes the browser.

    Binds an ephemeral port by default. If a fixed ``port`` is requested but in
    use, falls back to an ephemeral port. Reused by both the ``strix view``
    command and the in-TUI launcher; callers own the server's lifetime.

    ``steer_handler`` is supplied only by the in-TUI launcher, which runs inside
    the live scan process and can forward a message to a running agent. Left
    ``None`` (standalone ``strix view``), steering is reported unavailable.
    """
    assets_dir = bundle_dir()
    state = _ViewerState(
        run_dir=run_dir,
        assets_dir=assets_dir,
        steer_handler=steer_handler,
        approval_state=approval_state,
        approval_decide=approval_decide,
    )
    handler = _make_handler(state)

    try:
        httpd = ThreadingHTTPServer((host, port), handler)
    except OSError:
        if port == 0:
            raise
        logger.info("viewer port %s unavailable, falling back to an ephemeral port", port)
        httpd = ThreadingHTTPServer((host, 0), handler)

    httpd.daemon_threads = True
    bound_port = int(httpd.server_address[1])
    state.cookie_name = f"{SESSION_COOKIE_PREFIX}_{bound_port}"
    url = f"http://{host}:{bound_port}"

    thread = threading.Thread(target=httpd.serve_forever, name="strix-viewer", daemon=True)
    thread.start()

    if open_browser:
        _open_browser(authorized_url(url, state.session_token))

    return httpd, url, state.session_token


def _open_browser(url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:  # noqa: BLE001 - launching the browser is best-effort
        logger.debug("could not open browser for %s", url, exc_info=True)


__all__ = ["authorized_url", "bundle_dir", "bundle_is_built", "serve"]
