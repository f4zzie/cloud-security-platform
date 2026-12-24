"""The main workflows through the user interface. Run with: pytest tests/e2e -m e2e"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

from tests.e2e.conftest import ROOT

pytestmark = pytest.mark.e2e
Login = Callable[..., Page]
Shot = Callable[[str], None]

SCAN_PAGES = ("overview", "paths", "paths?view=all", "choke-points", "what-if", "risk", "findings", "inventory", "iam",
              "coverage", "history", "reports")  # fmt: skip
OTHER_PAGES = ("remediation", "scans", "imports", "accounts", "password", "users", "audit")
AXE = ROOT / "frontend" / "node_modules" / "axe-core" / "axe.min.js"


def number(text: str) -> int:
    match = re.search(r"[\d,]+", text)
    assert match
    return int(match.group().replace(",", ""))


def test_login_and_logout(page: Page, login: Login, shot: Shot) -> None:
    page.goto("/scan/2/paths")
    expect(page.get_by_role("heading", name="Cloud Security Posture")).to_be_visible()
    shot("login")
    page.get_by_label("User name").fill("admin")
    page.get_by_label("Password").fill("not the password")
    page.keyboard.press("Enter")
    expect(page.get_by_role("alert")).to_contain_text("The user name or password is wrong.")
    login()
    page.get_by_role("button", name="Log out").click()
    expect(page.get_by_label("User name")).to_be_visible()
    page.reload()
    expect(page.get_by_label("User name")).to_be_visible()


def test_overview_leads_to_paths(login: Login, shot: Shot) -> None:
    page = login()
    expect(page.get_by_role("heading", name="Overview")).to_be_visible()
    expect(page.get_by_text("Synthetic data.")).to_be_visible()
    shot("overview")
    chart = page.get_by_role("img", name=re.compile("Path risk: "))
    chart.focus()
    page.keyboard.press("ArrowRight")
    expect(page.locator(".tooltip")).to_contain_text("path risk")
    page.get_by_role("link", name=re.compile("Internet .* to meridian-customer-records")).first.click()
    expect(page.get_by_role("heading", name="Steps and evidence")).to_be_visible()


def test_evidence_of_each_step(login: Login, shot: Shot) -> None:
    page = login()
    page.goto("/scan/2/paths")
    steps = page.locator(".steps button")
    expect(steps).to_have_count(3)
    evidence = page.locator(".evidence")
    expect(evidence).to_contain_text("trust policy of ci-deploy")
    shot("path")
    page.locator(".edge").nth(1).click()
    expect(
        evidence.get_by_text("Step 2", exact=True).or_(evidence.get_by_text("Step 3", exact=True))
    ).to_be_visible()
    steps.nth(2).click()
    expect(evidence).to_contain_text("s3:GetObject")
    # The same with the keyboard.
    first = page.locator(".edge[aria-label^='Internet']").first
    first.focus()
    page.keyboard.press("Enter")
    expect(evidence).to_contain_text("Step 1")
    listed = page.locator(".path-list li button").count()
    assert listed == min(25, number(page.locator(".path-list h2").inner_text()))


def test_graph_shows_assurance_by_line_and_letter(login: Login, shot: Shot) -> None:
    page = login()
    page.goto("/scan/2/paths?view=all")
    expect(page.locator(".edge").first).to_be_visible()
    shot("graph")
    letters = {"VALIDATED": "V", "CONDITIONAL": "C", "THEORETICAL": "T"}
    dashes = set()
    for assurance, letter in letters.items():
        edge = page.locator(f".edge:has([data-assurance={assurance}])").first
        expect(edge.locator("text")).to_have_text(letter)
        line = edge.locator(".edge-line")
        dashes.add(line.evaluate("e => getComputedStyle(e).strokeDasharray"))
    assert len(dashes) == 3  # three line patterns
    # Left to right: a step never starts to the right of its end, except to close a cycle.
    boxes = page.locator(".node").evaluate_all("nodes => nodes.map(n => n.getBoundingClientRect().left)")
    assert len({round(b) for b in boxes}) >= 5
    page.get_by_role("combobox", name="Assurance").select_option("THEORETICAL")
    expect(page.locator(".path-list .assurance").first).to_have_text("Theoretical")
    expect(page.locator(".path-list")).not_to_contain_text("Validated")
    page.locator(".edge:has([data-assurance=THEORETICAL])").first.click()
    expect(page.locator(".evidence")).to_contain_text("Also needs")
    page.get_by_role("button", name="Zoom in").click()
    page.get_by_role("button", name="Fit").click()


def test_choke_point_what_if(login: Login, shot: Shot) -> None:
    page = login()
    page.goto("/scan/2/choke-points")
    row = page.locator("tbody tr").first
    before, after = (
        int(x.replace(",", "")) for x in re.findall(r"[\d,]+", row.locator("td.num small").inner_text())
    )
    shot("choke-points")
    row.get_by_role("link", name="What-if").click()
    effect = page.locator(".compare")
    expect(effect.locator(".hero")).to_have_text(f"{after:,}")
    expect(effect).to_contain_text(f"before {before:,}")
    shot("what-if")
    second = page.get_by_role("checkbox").nth(5)
    second.click()
    expect(second).to_be_checked()
    expect(page.get_by_text(re.compile("2 of .* ticked"))).to_be_visible()
    expect(effect.locator(".hero")).to_be_visible()
    page.get_by_role("button", name="Clear").click()
    expect(page.get_by_text("Tick at least one fix")).to_be_visible()


def test_finding_to_accepted_risk(login: Login, shot: Shot) -> None:
    page = login()
    page.goto("/scan/2/findings")
    page.get_by_label("Status").select_option("fail")
    page.get_by_label("Search").fill("MFA")
    page.get_by_role("button", name="Console users have MFA").first.click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_contain_text("Remediation")
    shot("finding")
    dialog.get_by_role("button", name="Track remediation").click()
    dialog.get_by_role("link", name="Open remediation item").click()
    item = page.get_by_role("dialog", name="Remediation item")
    item.get_by_label("Status").select_option("accepted_risk")
    until = (datetime.now(UTC) + timedelta(days=60)).date()
    item.get_by_label("Accepted until").fill(until.isoformat())
    item.get_by_label("Reason").fill("The help desk moves to single sign-on next month.")
    item.get_by_role("button", name="Save").click()
    expect(item.get_by_role("button", name="Save")).to_be_visible()
    expect(item.locator(".list")).to_contain_text("moves to single sign-on")
    shot("remediation")
    page.keyboard.press("Escape")
    expect(item).to_be_hidden()
    expect(page.locator("tbody")).to_contain_text("Accepted until")


def test_pending_search_does_not_undo_a_navigation(login: Login) -> None:
    """The search box waits 300 ms. Leaving the page just before that must not lead back to it."""
    page = login()
    page.context.new_cdp_session(page).send("Emulation.setCPUThrottlingRate", {"rate": 6})
    for wait in (230, 270, 290):
        page.goto("/scan/2/findings")
        expect(page.locator("tbody tr").first).to_be_visible()
        page.evaluate(
            """wait => {
                const input = document.querySelector("input[type=search]");
                Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, "MFA");
                input.dispatchEvent(new Event("input", { bubbles: true }));
                const link = [...document.querySelectorAll("nav a")].find(a => a.textContent === "Remediation");
                setTimeout(() => link.click(), wait);
            }""",
            wait,
        )
        expect(page.get_by_role("heading", name="Remediation", exact=True)).to_be_visible()
        page.wait_for_timeout(700)  # longer than the pause of the search box
        assert page.url.endswith("/remediation"), f"after {wait} ms: {page.url}"


def test_iam_explorer(login: Login, shot: Shot) -> None:
    page = login()
    page.goto("/scan/2/iam")
    page.get_by_label("Action").fill("s3:GetObject")
    page.get_by_label("Resource").fill("arn:aws:s3:::meridian-customer-records")
    page.get_by_role("button", name="Evaluate").click()
    answer = page.locator("summary", has_text="release-manager")
    expect(answer).to_contain_text("Allowed")
    answer.click()
    expect(page.locator("details[open] table")).to_contain_text("Allow")
    shot("iam-explorer")
    page.get_by_label("Resource").fill("not an arn")
    page.get_by_role("button", name="Evaluate").click()
    expect(page.get_by_role("alert")).to_contain_text("must be an ARN")


def test_history(login: Login, shot: Shot) -> None:
    page = login()
    page.goto("/scan/2/history")
    expect(page.get_by_role("heading", name="New attack paths (1)")).to_be_visible()
    expect(page.locator("main")).to_contain_text("incident-debug has administrator access")
    shot("history")
    page.locator("summary", has_text="contractor-raj").click()
    expect(page.locator("details[open]").get_by_label("After").first).to_contain_text("incident-debug")


def test_coverage_names_what_is_not_evaluated(
    login: Callable[..., Page], shot: Callable[[str], None]
) -> None:
    page = login()
    page.get_by_role("link", name="Coverage").click()
    panel = page.locator("section").filter(has=page.get_by_role("heading", name="escalation techniques"))
    expect(panel.get_by_text("ecs:ExecuteCommand")).to_be_visible()
    panel.get_by_text("techniques are evaluated").click()
    expect(panel.get_by_role("link", name="Rewrite a bucket policy to admit oneself")).to_be_visible()
    panel.scroll_into_view_if_needed()
    panel.evaluate("e => e.scrollIntoView()")
    shot("coverage")


def test_inventory_and_override(login: Login, shot: Shot) -> None:
    page = login()
    page.goto("/scan/2/inventory")
    page.get_by_label("Type").select_option("aws.s3.bucket")
    page.get_by_label("Search").fill("payroll")
    page.get_by_role("link", name="meridian-payroll", exact=True).click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_contain_text("arn:aws:s3:::meridian-payroll")
    shot("resource")
    dialog.get_by_text("Set sensitivity or business criticality").click()
    dialog.get_by_label("Data sensitivity").select_option("low")
    dialog.get_by_role("button", name="Save and analyse again").click()
    # The analysis runs in the background and the page follows by itself.
    expect(dialog).to_contain_text("low (set by a user)", timeout=60_000)
    dialog.get_by_role("button", name="Remove override").click()
    expect(dialog).not_to_contain_text("set by a user", timeout=60_000)


def test_import_and_new_scans(login: Login, shot: Shot) -> None:
    page = login()
    page.goto("/imports")
    shot("imports")
    samples = ROOT / "collectors" / "samples"
    page.get_by_label("OCSF JSON output").set_input_files(samples / "prowler-meridian.ocsf.json")
    page.get_by_role("button", name="Import").first.click()
    expect(page.get_by_role("status").filter(has_text="imported")).to_contain_text("analysed again")
    page.get_by_label("Relation").select_option("confirms")
    expect(page.locator("tbody tr").first).to_contain_text("Agrees with the built-in check", timeout=60_000)

    page.goto("/scans")
    page.get_by_role("button", name="New scan").click()
    page.get_by_label("Source").select_option("upload")
    page.locator("input[type=file][required]").set_input_files(samples / "prowler-meridian.ocsf.json")
    page.get_by_role("button", name="Upload and analyse").click()
    expect(page.get_by_role("alert")).to_contain_text("was not accepted")
    page.locator("input[type=file][required]").set_input_files(
        ROOT / "collectors" / "fixtures" / "meridian-week-1.json"
    )
    page.get_by_label("Name").fill("Uploaded in a test")
    page.get_by_role("button", name="Upload and analyse").click()
    link = page.get_by_role("link", name="Uploaded in a test")
    expect(link).to_be_visible(timeout=60_000)
    shot("scans")
    page.locator("tr", has=link).get_by_role("button", name="Delete").click(timeout=60_000)
    page.get_by_role("dialog").get_by_role("button", name="Delete scan").click()
    expect(link).to_be_hidden()


def test_reports_download(login: Login, tmp_path: Path) -> None:
    page = login()
    page.goto("/scan/2/reports")
    for name, start in (("HTML", b"<!doctype html>"), ("JSON", b"{"), ("CSV, findings", b"check_id,")):
        with page.expect_download() as download:
            page.get_by_role("link", name=f"Download {name}", exact=True).click()
        target = tmp_path / "report"
        download.value.save_as(target)
        assert target.read_bytes().startswith(start)


def test_accounts_users_and_roles(login: Login, page: Page) -> None:
    login()
    page.goto("/accounts")
    page.get_by_role("button", name="Add account").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("Account ID").fill("123456789012")
    dialog.get_by_label("Name", exact=True).fill("Sandbox")
    dialog.get_by_label("Role to assume").fill("arn:aws:iam::999999999999:role/x")
    dialog.get_by_role("button", name="Add account").click()
    expect(dialog.get_by_role("alert")).to_contain_text("belongs to another account")
    dialog.get_by_label("Role to assume").fill("arn:aws:iam::123456789012:role/cspm-scanner")
    dialog.get_by_role("button", name="Add account").click()
    row = page.locator("tr", has_text="Sandbox")
    expect(row).to_contain_text("role/cspm-scanner")
    row.get_by_role("button", name="Remove").click()
    page.get_by_role("dialog").get_by_role("button", name="Remove account").click()
    expect(row).to_be_hidden()

    page.goto("/users")
    page.get_by_role("button", name="Add user").click()
    dialog.get_by_label("User name").fill("reader")
    dialog.get_by_label("Password").fill("a-long-enough-one")
    dialog.get_by_role("button", name="Add user").click()
    expect(page.locator("tr", has_text="reader")).to_contain_text("Viewer")
    page.goto("/audit")
    expect(page.locator("tbody")).to_contain_text("user.create")
    page.get_by_role("button", name="Log out").click()
    expect(page.get_by_label("User name")).to_be_visible()

    login("reader", "a-long-enough-one")
    expect(page.get_by_role("link", name="Users", exact=True)).to_have_count(0)
    page.goto("/users")
    expect(page.get_by_text("This page needs the admin role")).to_be_visible()
    page.goto("/scan/2/findings?status=fail")
    page.locator("tbody button").first.click()
    expect(page.get_by_role("dialog")).to_contain_text("Evidence")
    expect(page.get_by_role("button", name="Track remediation")).to_have_count(0)


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_every_page_loads_and_is_accessible(login: Login, page: Page, shot: Shot, theme: str) -> None:
    """No page shows an error, and axe finds no serious accessibility problem in either theme."""
    login()
    if page.locator("html").get_attribute("data-theme") != theme:
        page.get_by_role("button", name=re.compile("theme")).click()
    problems = []
    for path in [*(f"/scan/2/{p}" for p in SCAN_PAGES), *(f"/{p}" for p in OTHER_PAGES)]:
        page.goto(path)
        page.wait_for_load_state("networkidle")
        expect(page.locator("h1")).to_have_count(1)
        assert page.get_by_role("alert").count() == 0, path
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (
            f"{path} is wider than the window"
        )
        if theme == "dark" and path.endswith("view=all"):
            shot("graph-dark")
        page.evaluate(AXE.read_text())
        found = page.evaluate("axe.run(document, {runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']})")
        for v in found["violations"]:
            problems.append(f"{path}: {v['id']} ({v['impact']}) {v['nodes'][0]['html'][:160]}")
    assert problems == []


def test_narrow_window(login: Login, page: Page) -> None:
    login()
    page.set_viewport_size({"width": 420, "height": 800})
    for path in ("/scan/2/overview", "/scan/2/paths", "/scan/2/findings", "/scans"):
        page.goto(path)
        page.wait_for_load_state("networkidle")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), path
