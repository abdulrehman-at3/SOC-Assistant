#!/usr/bin/env python3
"""Optional end-to-end UI check (spec section 42, "UI tests").

Starts SOCAssist on a temporary database, drives the real UI in headless Chromium and fails on any
unexpected console error or API error. Needs Playwright:

    pip install playwright && playwright install chromium
    python tests/e2e_ui_check.py                      # run the checks
    python tests/e2e_ui_check.py --shots docs/screenshots   # ...and save screenshots for the report
"""
import argparse
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANALYST = ("analyst1", "Watchtower#Soc2026")
ADMIN = ("admin", "Guardian#Soc2026")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shots", help="directory for screenshots")
    args = ap.parse_args()
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        sys.exit("Playwright is not installed:  pip install playwright && playwright install chromium")

    port, tmp = free_port(), tempfile.mkdtemp(prefix="socassist-e2e-")
    env = dict(os.environ, DATABASE_PATH=os.path.join(tmp, "e2e.db"), SOCASSIST_PORT=str(port), PASSWORD_HASH_METHOD="pbkdf2:sha256:1000",
               SECRET_KEY="e2e-secret-key-0123456789abcdef0123456789", SOCASSIST_ENV="development")
    server = subprocess.Popen([sys.executable, str(ROOT / "run.py")], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            urllib.request.urlopen(base + "/api/auth/session", timeout=1)
            break
        except OSError:
            time.sleep(0.5)
    else:
        server.kill()
        sys.exit("server did not start")

    shots = Path(args.shots) if args.shots else None
    if shots:
        shots.mkdir(parents=True, exist_ok=True)
    problems = []                                       # (the deliberate wrong-password attempt returns an expected 401)

    def watch(page):
        page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if m.type == "error" else None)
        page.on("pageerror", lambda e: problems.append(f"page error: {e}"))
        page.on("response", lambda r: problems.append(f"HTTP {r.status} {r.request.method} {r.url}") if r.status >= 400 and "/api/" in r.url else None)

    def shot(page, name, full=True):
        if shots:
            page.wait_for_timeout(500)
            page.screenshot(path=str(shots / f"{name}.png"), full_page=full)

    def sign_in(page, user, pw):
        page.goto(base)
        page.wait_for_selector("form")
        page.fill("input[name=username]", user)
        page.fill("input[name=password]", pw)
        page.click("button[type=submit]")
        page.wait_for_selector(".sidebar", timeout=15000)

    checks = []

    def check(label, condition):
        checks.append((label, bool(condition)))
        print(("  PASS  " if condition else "  FAIL  ") + label)

    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            ctx = browser.new_context(viewport={"width": 1440, "height": 900})
            page = ctx.new_page()
            watch(page)
            page.goto(base)
            page.wait_for_selector("form")
            shot(page, "01-login", full=False)
            page.fill("input[name=username]", ANALYST[0])
            page.fill("input[name=password]", "wrong-password-1!")
            page.click("button[type=submit]")
            page.wait_for_selector(".callout.bad", state="visible")
            check("wrong password shows a generic error", "Invalid username or password" in page.inner_text(".callout.bad"))
            sign_in(page, *ANALYST)
            page.wait_for_selector(".kpi")
            kpis = [e.inner_text().split("\n")[1] for e in page.query_selector_all(".kpi")]
            check("dashboard KPI cards (26 open, 3 critical, 1 investigating, 3 closed)", kpis == ["26", "3", "1", "3"])
            shot(page, "02-dashboard")

            page.goto(base + "/#/alerts")
            page.wait_for_selector("table.tbl")
            shot(page, "03-alert-queue", full=False)
            page.fill(".filters input[type=search]", "PowerShell")
            page.wait_for_timeout(900)
            check("alert search narrows the queue", len(page.query_selector_all("table.tbl tbody tr")) == 4)

            page.goto(base + "/#/alerts/ALT-1001")
            page.wait_for_selector(".kv")
            shot(page, "04-alert-detail", full=False)
            page.click("button:has-text('Investigate')")
            page.wait_for_selector(".case-id", timeout=15000)
            page.wait_for_timeout(500)
            check("investigation opens as INV-2026-000127", page.inner_text(".case-id") == "INV-2026-000127")
            shot(page, "05-workspace-overview")
            for tab, name in (("Entities", "06-entities"), ("Process", "07-process-tree"), ("Authentication", "08-authentication"),
                              ("Network", "09-network"), ("Related", "10-related-alerts"), ("Timeline", "11-timeline"),
                              ("Evidence", "12-evidence"), ("MITRE", "13-mitre"), ("Report", "15-report")):
                page.click(f".tab:has-text('{tab}')")
                page.wait_for_timeout(600)
                if tab == "Process":
                    tree = page.inner_text(".tree")
                    check("process tree shows the Word -> PowerShell chain", all(x in tree for x in ("explorer.exe", "winword.exe", "powershell.exe", "rundll32.exe")) and page.query_selector(".pnode.alert") is not None)
                shot(page, name)

            page.click(".tab:has-text('Evidence')")
            page.wait_for_timeout(400)
            for box in page.query_selector_all(".ind input[type=checkbox]:not([disabled])")[:3]:
                box.check()
            page.click("text=Add selected evidence")
            page.wait_for_timeout(1200)
            check("selected evidence is added to the case", len(page.query_selector_all(".card:has-text('Evidence in this investigation') tbody tr")) == 3)

            def work_tab():
                page.click(".tab:has-text('Analyst work')")
                page.wait_for_timeout(500)
            work_tab()
            page.fill("textarea[placeholder^='PowerShell was executed']", "PowerShell was spawned by WINWORD.EXE with an encoded payload and then connected to a known malicious IP.")
            page.click("text=Save findings")
            page.wait_for_timeout(900)
            work_tab()
            page.click(".vcard:has-text('True Positive')")
            page.click("text=Set verdict")
            page.wait_for_timeout(900)
            work_tab()
            page.fill("textarea[placeholder^='e.g. User confirmed']", "Called the user - they did not run PowerShell.")
            page.click("text=Add note")
            page.wait_for_timeout(900)
            work_tab()
            page.check(".actions-grid label:has-text('Isolate endpoint') input")
            page.check(".actions-grid label:has-text('Escalate to Tier-2') input")
            page.click("text=Save actions")
            page.wait_for_timeout(900)
            work_tab()
            page.click("button:has-text('Escalate case')")
            page.wait_for_timeout(1200)
            check("case moves to ESCALATED with the analyst's verdict", page.inner_text(".case-head .badge.st") == "ESCALATED" and "True Positive" in page.inner_text(".case-head"))
            work_tab()
            shot(page, "14-analyst-work")

            for path, name in (("/#/investigations", "16-cases"), ("/#/user/employee01", "17-user"), ("/#/ip/203.0.113.50", "18-ip-intel"), ("/#/search?q=WIN-PC-07", "19-search")):
                page.goto(base + path)
                page.wait_for_selector(".card")
                shot(page, name, full=False)
            page.goto(base + "/#/admin/analysts")
            page.wait_for_timeout(600)
            check("analysts cannot open admin pages", "only available to SOC admins" in page.inner_text("#view"))
            ctx.close()

            ctx = browser.new_context(viewport={"width": 1440, "height": 900})
            page = ctx.new_page()
            watch(page)
            sign_in(page, *ADMIN)
            for section, name in (("analysts", "20-admin-analysts"), ("rules", "21-admin-severity-rules"), ("intel", "22-admin-threat-intel"),
                                  ("stats", "23-admin-statistics"), ("audit", "24-admin-audit-log"), ("settings", "25-admin-settings")):
                page.goto(f"{base}/#/admin/{section}")
                page.wait_for_timeout(900)
                if section == "audit":
                    check("admin audit log lists the analyst's actions", "investigation.create" in page.inner_text("#view"))
                shot(page, name)
            browser.close()
    finally:
        server.terminate()

    unexpected = [p for p in problems if not ("401" in p and "/api/auth/login" in p) and "401 (UNAUTHORIZED)" not in p]
    for p in unexpected:
        print("  PROBLEM", p)
    failed = [c for c, ok in checks if not ok]
    print(f"\n{len(checks) - len(failed)}/{len(checks)} UI checks passed; {len(unexpected)} unexpected console/API problems")
    sys.exit(1 if failed or unexpected else 0)


if __name__ == "__main__":
    main()
