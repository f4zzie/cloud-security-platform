"""A real server process on a fresh demo database, used through a real browser.

CSPM_TEST_BROWSER   path of a Chromium executable (default: the one Playwright installed)
CSPM_SCREENSHOTS    directory for screenshots (default: none are kept)
CSPM_TRACES         directory for Playwright traces of failed tests (default: none are kept)
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import Browser, Page, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
PORT = 8102
URL = f"http://127.0.0.1:{PORT}"
PASSWORD = "correct-horse-battery"
FAILED = pytest.StashKey[bool]()


@pytest.fixture(scope="session")
def server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    if not (ROOT / "frontend" / "dist" / "index.html").is_file():
        pytest.fail("Build the frontend first: npm --prefix frontend run build")
    folder = tmp_path_factory.mktemp("e2e")
    env = {
        **os.environ,
        "CSPM_ENVIRONMENT": "development",
        "CSPM_DATABASE_URL": f"sqlite:///{folder}/e2e.db",
        "CSPM_PORT": str(PORT),
        "CSPM_LOGIN_MAX_FAILURES": "50",
        "CSPM_LIVE_SCANS": "true",  # the pages are tested; no account is configured
    }

    def cspm(*args: str, text: str = "") -> None:
        command = [sys.executable, "-m", "backend.app.cli", *args]
        subprocess.run(command, cwd=ROOT, env=env, input=text, text=True, check=True, timeout=120)

    cspm("migrate")
    cspm("create-admin", "admin", text=PASSWORD + "\n")
    cspm("seed-demo")
    with (folder / "server.log").open("w") as log:
        process = subprocess.Popen(
            [sys.executable, "-m", "backend.app.cli", "serve"], cwd=ROOT, env=env, stdout=log, stderr=log
        )
        try:
            _wait(process)
            yield URL
        finally:
            process.terminate()
            process.wait(timeout=20)


def _wait(process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        if process.poll() is not None:
            pytest.fail(f"the server stopped; is port {PORT} in use?")
        try:
            with urllib.request.urlopen(f"{URL}/api/v1/health", timeout=2):
                return
        except OSError:
            time.sleep(0.3)
    pytest.fail("the server did not start")


@pytest.fixture(scope="session")
def browser() -> Iterator[Browser]:
    with sync_playwright() as playwright:
        instance = playwright.chromium.launch(executable_path=os.environ.get("CSPM_TEST_BROWSER"))
        yield instance
        instance.close()


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]) -> Iterator[None]:
    report: Any = yield
    if report.failed:
        item.stash[FAILED] = True
    return report


@pytest.fixture
def page(server: str, browser: Browser, request: pytest.FixtureRequest) -> Iterator[Page]:
    """A new browser profile. Script errors and blocked content fail the test."""
    context = browser.new_context(
        viewport={"width": 1440, "height": 900}, base_url=server, accept_downloads=True
    )
    context.set_default_timeout(20_000)
    traces = os.environ.get("CSPM_TRACES")
    if traces:
        context.tracing.start(screenshots=True, snapshots=True)
    tab = context.new_page()
    problems: list[str] = []
    tab.on("pageerror", lambda error: problems.append(str(error)))
    # The browser logs every 4xx answer; only messages from the page itself count here.
    tab.on(
        "console",
        lambda m: (
            problems.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None
        ),
    )
    yield tab
    if traces:
        failed = request.node.stash.get(FAILED, False)
        context.tracing.stop(path=Path(traces) / f"{request.node.name}.zip" if failed else None)
    context.close()
    assert problems == []


@pytest.fixture
def login(page: Page) -> Callable[..., Page]:
    def run(username: str = "admin", password: str = PASSWORD) -> Page:
        page.goto("/")
        page.get_by_label("User name").fill(username)
        page.get_by_label("Password").fill(password)
        page.get_by_role("button", name="Log in").click()
        page.get_by_role("button", name="Log out").wait_for()
        return page

    return run


@pytest.fixture
def shot(page: Page) -> Callable[[str], None]:
    folder = os.environ.get("CSPM_SCREENSHOTS")

    def take(name: str) -> None:
        if folder:
            page.wait_for_load_state("networkidle")
            page.screenshot(path=Path(folder) / f"{name}.png")

    return take
