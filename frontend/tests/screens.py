"""UI smoke test + screenshots (desktop and phone) against the test stack. Fails on any JS error.
Run in mcr.microsoft.com/playwright/python: USM_UI_URL=http://frontend:8080 python screens.py /out"""
import os
import struct
import sys
import zlib

from playwright.sync_api import sync_playwright

URL, OUT = os.environ["USM_UI_URL"], sys.argv[1]
POP = ".menu-pop:not([hidden])"


def menu_items(page, trigger):
    page.click(trigger); page.wait_for_selector(POP)
    return [t.strip() for t in page.locator(f"{POP} [role=menuitem]").all_inner_texts()]


def pick(page, trigger, item):
    assert item in menu_items(page, trigger), f"menu item {item!r} missing"
    page.click(f"{POP} [role=menuitem]:has-text('{item}')")
SIZES = {"desktop": (1366, 850), "phone": (390, 844)}


def png(w=160, h=48):
    """A real (decodable) solid-colour PNG for the logo upload test."""
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    rows = b"".join(b"\x00" + bytes((79, 70, 229)) * w for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))

with sync_playwright() as p:
    browser = p.chromium.launch()
    for name, (w, h) in SIZES.items():
        page = browser.new_page(viewport={"width": w, "height": h})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: m.type == "error" and errors.append(m.text))

        page.goto(f"{URL}/#/login"); page.wait_for_selector("text=DEV LOGIN")
        assert page.locator("#top").is_hidden(), "header (Sign out) visible on the login page"
        page.screenshot(path=f"{OUT}/{name}-1-login.png")
        page.fill("input[type=email]", "admin@example.com"); page.click("text=Sign in (dev)")
        page.wait_for_selector("text=stg--api"); page.screenshot(path=f"{OUT}/{name}-2-bundles.png", full_page=True)
        assert page.locator(".brow").count() == 3, "explorer should list all 3 test bundles"
        page.click("[data-view=list]"); page.wait_for_selector(".btable")
        assert page.locator(".brow.line").count() == 3 and page.locator(".bhead .sorth").count() == 4, "list view: 3 rows, 4 sortable columns"
        assert page.locator(".brow.line .bcrt small").count() == 3 and page.locator(".brow.line .bmod small").count() == 3, "list view: created + modified dates"
        page.click(".bhead .sorth[data-sort=name]")
        assert page.locator(".brow.line .bfull").all_inner_texts() == ["prod--api", "stg--api", "stg--web"], "list: name A-Z"
        page.click(".bhead .sorth[data-sort=name]")
        assert page.locator(".brow.line .bfull").first.inner_text() == "stg--web", "list: name Z-A"
        page.click(".bhead .sorth[data-sort=modified]")
        assert "▼" in page.inner_text(".bhead .sorth.on"), "date column should start newest first"
        page.screenshot(path=f"{OUT}/{name}-2c-bundles-list.png", full_page=True)
        page.click("[data-view=grid]"); page.wait_for_selector(".brows")
        assert page.locator(".env-rail").bounding_box()["y"] <= page.locator(".blist").bounding_box()["y"], "env selector rendered below the list"
        page.click(".rail-item:has-text('prod')")
        assert page.locator(".brow").count() == 1 and "env=prod" in page.url, "env rail did not filter to prod"
        page.click(".rail-item.all")
        page.fill("input.search", "stg web")
        assert page.locator(".brow").count() == 1, "multi-word search should match only stg--web"
        page.fill("input.search", "")
        items = menu_items(page, ".brow:has-text('stg--web') .icon-btn")
        assert items == ["Open", "Add key", "Versions", "Rename bundle", "Delete bundle"], f"admin bundle menu: {items}"
        bg = page.evaluate("getComputedStyle(document.querySelector('.menu-pop:not([hidden]) .menu-item.danger')).backgroundColor")
        assert bg in ("transparent", "rgba(0, 0, 0, 0)"), f"danger menu item is filled ({bg}), its label is unreadable"
        page.screenshot(path=f"{OUT}/{name}-2b-bundle-menu.png")
        page.keyboard.press("Escape"); assert page.locator(POP).count() == 0, "Esc did not close the menu"
        prod_items = menu_items(page, ".brow:has-text('prod--api') .icon-btn")
        assert "Delete bundle" not in prod_items and "Rename bundle" not in prod_items, f"prod bundle offers {prod_items}"
        page.keyboard.press("Escape")
        pick(page, ".brow:has-text('stg--web') .icon-btn", "Add key"); page.wait_for_selector("dialog[open] >> text=Add key to stg--web")
        assert "add=1" not in page.url, "?add=1 left in the URL"
        page.click("#dlg-cancel"); page.goto(f"{URL}/#/v/test"); page.wait_for_selector("text=stg--api")
        page.fill("input.search", "stg api"); page.press("input.search", "Enter")
        page.wait_for_selector("text=DB_PASSWORD")
        assert page.get_attribute(".khead .sorth.on", "data-sort") == "modified", "keys should sort by last modified by default"
        page.wait_for_function("![...document.querySelectorAll('.ktable .tcell')].some(e => e.textContent === '…')")
        n = page.locator(".ktable .krow").count()
        assert page.locator(".ktable .kcrt").count() == n and page.locator(".ktable .kmod").count() == n, "created / modified column missing"
        page.screenshot(path=f"{OUT}/{name}-3-keys.png", full_page=True)
        page.click(".khead .sorth[data-sort=name]")                       # the steps below expect name order (A-Z)
        keys = page.locator(".krow .kname code").all_inner_texts()
        assert keys == sorted(keys) and keys[0] == "DB_PASSWORD" and "▲" in page.inner_text(".khead .sorth.on"), f"name sort A-Z: {keys}"
        page.click(".khead .sorth[data-sort=name]")
        assert page.locator(".krow .kname code").all_inner_texts() == keys[::-1] and "▼" in page.inner_text(".khead .sorth.on"), "second click should reverse"
        page.click(".khead .sorth[data-sort=name]")
        assert "seed-value" not in page.content(), "secret value visible in the page"
        page.click(".krow button:has-text('View') >> nth=0"); page.wait_for_selector("dialog[open]")
        page.fill("input[name=reason]", "UI smoke test"); page.click("#dlg-ok"); page.wait_for_selector("text=masked by default")
        page.screenshot(path=f"{OUT}/{name}-3b-reveal-masked.png")
        assert "seed-value" not in page.inner_text("dialog"), "revealed value not masked by default"
        page.click("dialog button:has-text('Show')")
        assert "seed-value" in page.inner_text("dialog"), "Show did not unmask"
        page.click("#dlg-cancel")
        assert "seed-value" not in page.content(), "value left in the page after closing"
        page.click(".krow button:has-text('Update') >> nth=0"); page.wait_for_selector("dialog[open]")
        page.screenshot(path=f"{OUT}/{name}-4-update-dialog.png")
        page.click("#dlg-cancel")

        # key group (api-secret): view all, bulk edit, and delete of a scratch group
        head = ".secret-head:has(code:text-is('api-secret')) .icon-btn"
        items = menu_items(page, head)
        assert items == ["View values", "Edit values", "Rename group", "Delete group"], f"admin group menu: {items}"
        page.screenshot(path=f"{OUT}/{name}-4b-group-menu.png")
        page.keyboard.press("Escape")
        pick(page, head, "View values"); page.fill("input[name=reason]", "UI group view"); page.click("#dlg-ok")
        page.wait_for_selector("text=masked by default")
        assert "seed-value" not in page.inner_text("dialog") and page.locator("dialog .grow").count() >= 2
        page.click("dialog button:has-text('Show all')")
        shown = page.locator("dialog .gval").all_inner_texts()
        assert shown and not any("•" in t for t in shown), f"Show all did not unmask: {len(shown)} values"
        page.screenshot(path=f"{OUT}/{name}-4c-group-view.png")
        page.click("#dlg-cancel")
        assert "seed-value" not in page.content(), "group values left in the page after closing"
        pick(page, head, "Edit values"); page.wait_for_selector("dialog.wide[open] .erow")
        page.fill("dialog .erow:has-text('TOKEN') textarea", f"ui-{name}-changed")
        page.click("dialog button:has-text('Add key to group')")
        page.fill("dialog .erow.new input.gname", f"EXTRA_{name.upper()}"); page.fill("dialog .erow.new textarea", "extra-value")
        page.screenshot(path=f"{OUT}/{name}-4d-group-edit.png")
        page.click("#dlg-ok"); page.wait_for_selector("text=Saved: 1 changed, 1 added")
        page.wait_for_selector(f"text=EXTRA_{name.upper()}")
        page.click("button:has-text('Add key')"); page.fill("input[name=key]", "scratch__A"); page.fill("textarea[name=value]", "scratch-value")
        page.click("#dlg-ok"); page.wait_for_selector(".secret-head code:text-is('scratch')")
        page.goto(f"{URL}/#/v/test/b/prod--api"); page.wait_for_selector(".krow")
        assert page.locator(".krow button:has-text('Rename')").count() == 1, "admin: Rename missing in prod"
        assert "Rename group" in menu_items(page, ".secret-head .icon-btn >> nth=0"), "admin: Rename group missing in prod"
        page.keyboard.press("Escape"); page.goto(f"{URL}/#/v/test/b/stg--api"); page.wait_for_selector(".secret-head code:text-is('scratch')")
        page.click(".krow:has(code[title='scratch__A']) button:has-text('Rename')")
        page.wait_for_selector("dialog[open] >> text=Workloads reading the old key name break until their ExternalSecret is updated")
        page.fill("input[name=new_key]", "scratch__B"); page.fill("input[name=reason]", "UI rename key")
        page.screenshot(path=f"{OUT}/{name}-4e-rename-key.png"); page.click("#dlg-ok")
        page.wait_for_selector("text=Renamed scratch__A → scratch__B"); page.wait_for_selector(".krow code[title='scratch__B']")
        assert page.locator(".krow code[title='scratch__A']").count() == 0, "old key name still shown after rename"
        pick(page, ".secret-head:has(code:text-is('scratch')) .icon-btn", "Rename group")
        page.wait_for_selector("dialog[open] >> text=Workloads reading the old key name break until their ExternalSecret is updated")
        page.fill("input[name=new_group]", "scratchx"); page.fill("input[name=reason]", "UI rename group")
        page.screenshot(path=f"{OUT}/{name}-4f-rename-group.png"); page.click("#dlg-ok")
        page.wait_for_selector(".secret-head code:text-is('scratchx')")
        assert page.locator(".secret-head code:text-is('scratch')").count() == 0, "old group still shown after rename"
        pick(page, ".secret-head:has(code:text-is('scratchx')) .icon-btn", "Delete group")
        page.fill("input[name=confirm]", "scratchx"); page.click("#dlg-ok"); page.wait_for_selector("text=Deleted 1 keys of scratchx")
        assert page.locator(".secret-head code:text-is('scratchx')").count() == 0, "group still shown after delete"
        page.click("text=Versions"); page.wait_for_selector("text=current")
        page.screenshot(path=f"{OUT}/{name}-5-versions.png", full_page=True)
        page.goto(f"{URL}/#/users"); page.wait_for_selector("table >> text=admin@example.com")
        page.screenshot(path=f"{OUT}/{name}-6-users.png", full_page=True)
        page.goto(f"{URL}/#/audit"); page.wait_for_selector("text=Audit log")
        page.screenshot(path=f"{OUT}/{name}-7-audit.png", full_page=True)
        page.goto(f"{URL}/#/v/test"); page.wait_for_selector("text=stg--web")
        pick(page, ".brow:has-text('stg--web') .icon-btn", "Delete bundle"); page.wait_for_selector("dialog[open]")
        page.fill("input[name=reason]", "UI test delete"); page.fill("input[name=confirm]", "stg--wrong")
        n = len(errors); page.click("#dlg-ok"); page.wait_for_selector("#dlg-err:not([hidden])")
        assert all("400" in e for e in errors[n:]), errors[n:]
        del errors[n:]                                  # the expected 400 for the wrong name
        page.fill("input[name=confirm]", "stg--web"); page.screenshot(path=f"{OUT}/{name}-7b-delete-bundle.png"); page.click("#dlg-ok")
        page.wait_for_selector("text=A backup was kept")
        page.wait_for_function("document.querySelectorAll('.brow').length === 2")
        page.goto(f"{URL}/#/settings"); page.wait_for_selector("text=Organization branding")
        page.click(".deleted tr:has-text('stg--web') button:has-text('Restore') >> nth=0"); page.wait_for_selector("dialog[open]")
        page.fill("input[name=confirm]", "stg--web"); page.click("#dlg-ok"); page.wait_for_selector("text=Restored stg--web")
        page.screenshot(path=f"{OUT}/{name}-7c-deleted-bundles.png", full_page=True)
        page.goto(f"{URL}/#/v/test/b/stg--web"); page.wait_for_selector(".krow")
        page.goto(f"{URL}/#/v/test"); page.wait_for_selector("text=stg--web")
        page.click(".page-head button:has-text('New bundle')"); page.wait_for_selector("dialog[open] >> text=Bundle name")
        page.fill("[name=env]", "uitest"); page.fill("[name=group]", f"b{name}")
        assert page.inner_text("dialog code") == f"uitest--b{name}", "bundle name preview"
        page.fill("[name=key]", "app__K"); page.fill("textarea[name=value]", "ui-created-value")
        page.screenshot(path=f"{OUT}/{name}-7d-new-bundle.png"); page.click("#dlg-ok")
        page.wait_for_selector(f"text=Created uitest--b{name}"); page.wait_for_selector(".krow >> text=K")
        page.goto(f"{URL}/#/v/test?env=uitest"); page.wait_for_selector(f".brow:has-text('uitest--b{name}')")
        pick(page, f".brow:has-text('uitest--b{name}') .icon-btn", "Rename bundle")
        page.wait_for_selector(f"dialog[open] >> text=Workloads reading uitest--b{name} break")
        page.fill("dialog [name=group]", f"r{name}"); page.fill("input[name=reason]", "UI rename bundle")
        page.fill("input[name=confirm]", f"uitest--b{name}"); page.screenshot(path=f"{OUT}/{name}-7f-rename-bundle.png"); page.click("#dlg-ok")
        page.wait_for_selector(f"text=Renamed uitest--b{name} → uitest--r{name}")
        page.wait_for_selector(f".brow:has-text('uitest--r{name}')")
        assert page.locator(f".brow:has-text('uitest--b{name}')").count() == 0, "old bundle still listed after rename"
        page.goto(f"{URL}/#/v/test/b/uitest--r{name}"); page.wait_for_selector(".krow >> text=K")
        page.click(".krow button:has-text('Delete')"); page.fill("input[name=confirm]", "app__K"); page.click("#dlg-ok")
        page.wait_for_selector("text=This bundle has no keys yet")
        page.goto(f"{URL}/#/v/test?env=uitest"); page.wait_for_selector(".list-head button:has-text('Delete environment')")
        page.click(".list-head button:has-text('Delete environment')"); page.fill("input[name=reason]", "UI test cleanup")
        page.fill("input[name=confirm]", "uitest"); page.screenshot(path=f"{OUT}/{name}-7e-delete-env.png"); page.click("#dlg-ok")
        page.wait_for_selector("text=Deleted environment uitest (1 bundle)")
        assert page.locator(".rail-item:has-text('uitest')").count() == 0, "deleted environment still in the rail"
        page.goto(f"{URL}/#/settings"); page.wait_for_selector("text=Organization branding")
        page.fill(".settings input.full", "Acme Corp")
        page.set_input_files("input.file-in", files=[{"name": "logo.png", "mimeType": "image/png", "buffer": png()}])
        page.wait_for_selector(".preview-wrap img.org-logo")
        page.click("button:has-text('Save branding')"); page.wait_for_selector("text=Saved.")
        page.screenshot(path=f"{OUT}/{name}-8-settings.png", full_page=True)
        width = page.evaluate("document.documentElement.scrollWidth")
        assert width <= w + 1, f"{name}: page scrolls horizontally ({width}px > {w}px)"
        page.click("#logout"); page.wait_for_selector("text=DEV LOGIN")
        assert page.locator("#top").is_hidden(), "header (Sign out) still visible after signing out"
        assert page.inner_text(".login-main .org-name") == "Acme Corp", "org name missing on the sign-in page"
        assert page.evaluate("document.querySelector('.login-main img.org-logo').naturalWidth") > 0, "org logo did not load"
        page.screenshot(path=f"{OUT}/{name}-9-login-branded.png")
        page.fill("input[type=email]", "admin@example.com"); page.click("text=Sign in (dev)"); page.wait_for_selector("text=stg--api")
        page.goto(f"{URL}/#/settings"); page.wait_for_selector("text=Organization branding")
        page.click(".logo-slot button:has-text('Remove')"); page.fill(".settings input.full", "")
        page.click("button:has-text('Save branding')"); page.wait_for_selector("text=Saved.")
        page.click("#logout"); page.wait_for_selector("text=DEV LOGIN")
        assert page.locator(".login-main .org-block").count() == 0, "branding still shown after it was cleared"
        assert not errors, f"{name}: browser errors: {errors}"
        print(f"{name}: ok, no JS errors, no horizontal scroll")
        page.close()

    # role checks in the browser: viewer = names only, editor = add/update only (users created by the API tests)
    expect = {"viewer@example.com": {"new": 0, "bundle": ["Open", "Versions"], "group": [], "View": 0, "Update": 0, "Rename": 0, "Delete": 0, "Add key": 0},
              "editor@example.com": {"new": 1, "bundle": ["Open", "Add key", "Versions"], "group": ["Edit values", "Rename group"], "View": 0, "Update": 1, "Rename": 1, "Delete": 0, "Add key": 1}}
    for email, want in expect.items():
        page = browser.new_page(viewport={"width": 1366, "height": 850})
        page.goto(f"{URL}/#/login"); page.wait_for_selector("text=DEV LOGIN")
        page.fill("input[type=email]", email); page.click("text=Sign in (dev)")
        page.wait_for_selector("text=stg--api")
        got = {"new": int(page.locator("button:has-text('New bundle')").count() > 0),
               "bundle": menu_items(page, ".brow:has-text('stg--api') .icon-btn")}
        page.keyboard.press("Escape")
        page.click("text=stg--api"); page.wait_for_selector("text=DB_PASSWORD")
        got["group"] = menu_items(page, ".secret-head .icon-btn >> nth=0") if page.locator(".secret-head .icon-btn").count() else []
        page.keyboard.press("Escape")
        for b in ("View", "Update", "Rename", "Delete", "Add key"):
            got[b] = int(page.locator(f".krow button:has-text('{b}'), .toolbar button:has-text('{b}')").count() > 0)
        assert page.locator("button:has-text('Delete bundle')").count() == 0, f"{email}: Delete bundle shown"
        page.goto(f"{URL}/#/v/test/b/prod--api"); page.wait_for_selector(".krow")
        prod = {"rename": page.locator(".krow button:has-text('Rename')").count(),
                "group": menu_items(page, ".secret-head .icon-btn >> nth=0") if page.locator(".secret-head .icon-btn").count() else []}
        page.keyboard.press("Escape")
        assert prod["rename"] == 0 and "Rename group" not in prod["group"], f"{email}: rename offered in prod: {prod}"
        assert got == want, f"{email}: got {got}, expected {want}"
        assert page.locator("nav a:has-text('Users')").is_hidden() and page.locator("nav a:has-text('Audit')").is_hidden()
        page.screenshot(path=f"{OUT}/role-{email.split('@')[0]}-keys.png", full_page=True)
        print(f"{email.split('@')[0]}: {got} - ok")
        page.close()
    browser.close()
