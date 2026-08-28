"""Native desktop shell for the existing FastAPI + React app."""

from __future__ import annotations

import argparse
import os
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlencode

from personal_rag.config import PROJECT_ROOT
from personal_rag.desktop_webview_storage import (
    WebviewSessionStorage,
    WebviewStorageError,
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8010
DEFAULT_TITLE = "个人知识库"
DEFAULT_STARTUP_TIMEOUT_SECONDS = 120.0
DEFAULT_HOME_TIMEOUT_SECONDS = 30.0


class DesktopStartupError(RuntimeError):
    def __init__(self, stage: str, error_code: str) -> None:
        self.diagnostic = {
            "schema_version": 1,
            "status": "failed",
            "stage": stage,
            "error_code": error_code,
        }
        super().__init__(error_code)


def desktop_log_path(project_root: Path = PROJECT_ROOT) -> Path:
    return project_root / "data" / "logs" / "desktop.log"


def write_desktop_log(event: str, detail: str = "") -> None:
    try:
        path = desktop_log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%S")
        suffix = f" {detail}" if detail else ""
        with path.open("a", encoding="utf-8") as handle:
            handle.write(f"{timestamp} {event}{suffix}\n")
    except OSError:
        return


def desktop_uvicorn_log_config() -> dict[str, Any]:
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "handlers": {
            "null": {
                "class": "logging.NullHandler",
            },
        },
        "loggers": {
            "uvicorn": {
                "handlers": ["null"],
                "level": "WARNING",
                "propagate": False,
            },
            "uvicorn.error": {
                "handlers": ["null"],
                "level": "WARNING",
                "propagate": False,
            },
            "uvicorn.access": {
                "handlers": ["null"],
                "level": "WARNING",
                "propagate": False,
            },
        },
    }


def wait_for_http(
    url: str,
    *,
    timeout_seconds: float = 30.0,
    opener: Any = None,
    sleep: Any = None,
) -> None:
    """Wait until a local HTTP endpoint responds with a 2xx/3xx status."""

    if opener is None:
        proxyless_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({})
        )
        open_url = proxyless_opener.open
    else:
        open_url = opener
    sleep_fn = sleep or time.sleep
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            response = open_url(url, timeout=2)
            try:
                status = int(getattr(response, "status", 200))
                if 200 <= status < 400:
                    return
            finally:
                close = getattr(response, "close", None)
                if callable(close):
                    close()
        except (OSError, urllib.error.URLError) as exc:
            del exc
        sleep_fn(0.25)
    raise TimeoutError("Desktop server did not become ready")


def is_port_available(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
        except OSError:
            return False
        return True


def find_available_port(host: str, preferred_port: int, *, max_attempts: int = 20) -> int:
    for port in range(preferred_port, preferred_port + max_attempts):
        if is_port_available(host, port):
            return port
    raise RuntimeError(
        f"No available desktop port from {preferred_port} to "
        f"{preferred_port + max_attempts - 1}"
    )


@dataclass(slots=True)
class DesktopServer:
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    instance_id: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    management_token: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    startup_timeout_seconds: float = DEFAULT_STARTUP_TIMEOUT_SECONDS
    home_timeout_seconds: float = DEFAULT_HOME_TIMEOUT_SECONDS
    server: Any = None
    thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> str:
        write_desktop_log("desktop_server.start.begin", f"port={self.port}")
        selected_port = find_available_port(self.host, self.port)
        if selected_port != self.port:
            write_desktop_log(
                "desktop_server.port.shift",
                f"port={selected_port}",
            )
            self.port = selected_port
        write_desktop_log("desktop_server.import_uvicorn.begin")
        import uvicorn

        write_desktop_log("desktop_server.import_uvicorn.done")
        write_desktop_log("desktop_server.import_app.begin")
        from personal_rag.server import app

        write_desktop_log("desktop_server.import_app.done")
        app_state = getattr(app, "state", None)
        if app_state is None:
            app_state = SimpleNamespace()
            app.state = app_state
        app_state.desktop_instance_id = self.instance_id
        app_state.management_token = self.management_token
        config = uvicorn.Config(
            app,
            host=self.host,
            port=self.port,
            log_config=desktop_uvicorn_log_config(),
            log_level="warning",
            access_log=False,
        )
        self.server = uvicorn.Server(config)
        worker_outcome: dict[str, bool] = {
            "exception_seen": False,
            "finished": False,
        }

        def run_server() -> None:
            try:
                self.server.run()
            except BaseException:
                worker_outcome["exception_seen"] = True
            finally:
                worker_outcome["finished"] = True

        self.thread = threading.Thread(
            target=run_server,
            name="personal-rag-desktop-server",
            daemon=True,
        )
        write_desktop_log("desktop_server.thread.start")
        self.thread.start()
        self._raise_worker_failure(worker_outcome, stage="health_wait")
        write_desktop_log(
            "desktop_server.wait_health.begin",
            f"timeout={self.startup_timeout_seconds:g}",
        )
        health_query = urlencode({"instance_id": self.instance_id})
        try:
            wait_for_http(
                f"{self.url}/api/desktop/health?{health_query}",
                timeout_seconds=self.startup_timeout_seconds,
            )
        except TimeoutError:
            self._raise_worker_failure(worker_outcome, stage="health_wait")
            raise DesktopStartupError("health_wait", "health_timeout") from None
        self._raise_worker_failure(worker_outcome, stage="health_wait")
        write_desktop_log(
            "desktop_server.wait_home.begin",
            f"timeout={self.home_timeout_seconds:g}",
        )
        try:
            wait_for_http(f"{self.url}/", timeout_seconds=self.home_timeout_seconds)
        except TimeoutError:
            self._raise_worker_failure(worker_outcome, stage="home_wait")
            raise DesktopStartupError("home_wait", "home_timeout") from None
        self._raise_worker_failure(worker_outcome, stage="home_wait")
        write_desktop_log("desktop_server.ready")
        fragment = urlencode({"management_token": self.management_token})
        return f"{self.url}/#{fragment}"

    @staticmethod
    def _raise_worker_failure(
        worker_outcome: dict[str, bool],
        *,
        stage: str,
    ) -> None:
        if worker_outcome["exception_seen"]:
            write_desktop_log(
                "desktop_server.failed",
                "schema_version=1 status=failed stage=server_start "
                "error_code=server_startup_exception",
            )
            raise DesktopStartupError(stage="server_start", error_code="server_startup_exception")
        if worker_outcome["finished"]:
            write_desktop_log(
                "desktop_server.failed",
                f"schema_version=1 status=failed stage={stage} "
                "error_code=server_thread_exited",
            )
            raise DesktopStartupError(stage=stage, error_code="server_thread_exited")

    def stop(self) -> None:
        write_desktop_log("desktop_server.stop.begin")
        if self.server is not None:
            self.server.should_exit = True
        if self.thread is not None and self.thread.is_alive():
            self.thread.join(timeout=5)
        write_desktop_log("desktop_server.stop.done")


def open_desktop_window(
    url: str,
    *,
    storage_path: Path,
    title: str = DEFAULT_TITLE,
    width: int = 1220,
    height: int = 820,
    webview_module: Any = None,
) -> None:
    """Open the local app in a native desktop window."""

    if webview_module is None:
        try:
            import webview as webview_module
        except ImportError as exc:
            raise RuntimeError(
                "pywebview is not installed. Run: uv sync --extra desktop --extra dev"
            ) from exc
    webview_module.create_window(title, url, width=width, height=height)
    webview_module.start(
        private_mode=False,
        storage_path=os.fspath(storage_path),
    )


def run_desktop_app(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    server: DesktopServer | None = None,
) -> int:
    write_desktop_log("run_desktop_app.begin", f"port={port}")
    desktop_server = server or DesktopServer(host=host, port=port)
    storage: WebviewSessionStorage | None = None
    try:
        url = desktop_server.start()
        storage = WebviewSessionStorage.create()
        write_desktop_log("webview_storage.created")
        if storage.startup_cleanup_deferred:
            write_desktop_log("webview_storage.cleanup_deferred")
        open_desktop_window(url, storage_path=storage.path)
    except WebviewStorageError as exc:
        write_desktop_log("run_desktop_app.failed", exc.code)
        raise
    except Exception as exc:
        if isinstance(exc, DesktopStartupError):
            diagnostic = exc.diagnostic
        else:
            diagnostic = {
                "schema_version": 1,
                "status": "failed",
                "stage": "server_start",
                "error_code": "desktop_startup_failed",
            }
        write_desktop_log(
            "run_desktop_app.failed",
            (
                "schema_version={schema_version} status={status} stage={stage} "
                "error_code={error_code}"
            ).format(**diagnostic),
        )
        raise
    finally:
        try:
            desktop_server.stop()
        finally:
            if storage is not None:
                try:
                    cleaned = storage.close()
                except WebviewStorageError as exc:
                    write_desktop_log("webview_storage.failed", exc.code)
                    raise
                write_desktop_log(
                    "webview_storage.cleaned"
                    if cleaned
                    else "webview_storage.cleanup_deferred"
                )
        write_desktop_log("run_desktop_app.end")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Start Personal RAG as a desktop app")
    parser.add_argument("--host", default=DEFAULT_HOST, choices=(DEFAULT_HOST,))
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    return parser


def show_desktop_error(message: str) -> None:
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(None, message, DEFAULT_TITLE, 0x10)
    except Exception:
        write_desktop_log("desktop_error.dialog.failed")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run_desktop_app(host=args.host, port=args.port)
    except Exception as exc:
        error_code = getattr(exc, "diagnostic", {}).get("error_code", "desktop_startup_failed")
        show_desktop_error(
            "个人知识库启动失败。\n\n"
            "首次安装后的启动可能需要更长时间，请稍后重试。\n"
            f"错误代码：{error_code}"
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
