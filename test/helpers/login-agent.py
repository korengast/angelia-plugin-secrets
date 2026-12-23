"""Ordinary page work of an agent with Python Playwright, over the socket of the login browser.
Arguments: <socket> <session id> <site origin> <other site origin> <work folder>. Prints one JSON object: step -> "ok" or the error."""
import json
import os
import subprocess
import sys

from playwright.sync_api import sync_playwright

SOCKET, SESSION, SITE, OTHER, WORK = sys.argv[1:]
URL = f"ws+unix:{SOCKET}:/session/{SESSION}"
out = {}


def step(name, job):
    try:
        got = job()
        out[name] = "ok" if got in (None, True) else f"wrong: {str(got)[:200]}"
    except Exception as e:  # noqa: BLE001
        out[name] = str(e)[:400]


def is_(a, b):
    return True if a == b else f"{a!r} is not {b!r}"


with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp(URL)
    context = browser.contexts[0]
    page = context.pages[0]
    page.set_default_timeout(8000)
    step("the signed-in tab", lambda: is_(page.locator("#in").inner_text(), "Welcome"))
    step("goto", lambda: is_(page.goto(SITE + "/app").status, 200))
    step("signed in", lambda: is_(page.locator("#who").inner_text(), "signed in"))
    step("fill and click", lambda: (page.fill("#i", "abc"), page.click("#b"), is_(page.inner_text("#o"), "abc"))[-1])
    step("type and press", lambda: (page.press("#i", "End"), page.locator("#i").press_sequentially("de"), page.press("#i", "Backspace"), is_(page.input_value("#i"), "abcd"))[-1])
    step("select", lambda: is_(page.select_option("#s", "b"), ["b"]))
    step("hover", lambda: page.hover("#b"))
    step("drag", lambda: (page.drag_and_drop("#g", "#t"), is_(page.inner_text("#t"), "dropped"))[-1])
    step("text and content", lambda: "Cancel" in page.inner_text("body") and "<select" in page.content())
    step("wait", lambda: (page.evaluate("setTimeout(()=>{document.body.append(Object.assign(document.createElement('i'),{id:'late'}))},300)"), page.wait_for_selector("#late", state="attached"), page.wait_for_function("document.readyState==='complete'"), None)[-1])
    step("screenshots", lambda: all(len(x) > 500 for x in (page.screenshot(), page.screenshot(full_page=True, type="jpeg"), page.locator("#b").screenshot())))
    step("evaluate", lambda: is_(page.evaluate("async (x) => ({a: x + 1})", 1), {"a": 2}))
    step("handles", lambda: is_(sorted(page.evaluate_handle("({a: document.body, b: 2})").get_properties()), ["a", "b"]))
    step("aria snapshot", lambda: "button" in page.locator("body").aria_snapshot())
    step("frame of another site", lambda: is_(page.frame_locator("#f").locator("#in").inner_text(), "frame"))
    step("type in the frame", lambda: (page.frame_locator("#f").locator("#fi").fill("x"), is_(page.frame_locator("#f").locator("#fi").input_value(), "x"))[-1])
    step("worker", lambda: is_(page.evaluate("new Promise(k=>{const w=new Worker('/app.worker.js');w.onmessage=e=>k(e.data);w.postMessage(1)})"), 2))
    step("service worker", lambda: is_(page.evaluate("navigator.serviceWorker.register('/worker.js').then(()=>navigator.serviceWorker.ready).then(()=>1)"), 1))

    def download(selector, content):
        with page.expect_download() as d:
            page.click(selector)
        guid = os.path.basename(d.value.path())
        to = os.path.join(WORK, d.value.suggested_filename)
        subprocess.run(["curl", "-sS", "--fail", "--unix-socket", SOCKET, "-o", to, f"http://x/session/{SESSION}/download/{guid}"], check=True)
        with open(to, "rb") as f:
            return is_(f.read(), content)

    step("download", lambda: download("#d", b"file data"))
    step("a PDF is a download", lambda: download("#pdf", b"%PDF-1.4 sample"))
    step("upload a buffer", lambda: (page.set_input_files("#u", files=[{"name": "a.txt", "mimeType": "text/plain", "buffer": b"xyz"}]), is_(page.evaluate("document.querySelector('#u').files[0].text()"), "xyz"))[-1])

    # About 6 seconds of work in Playwright and the page, also without the proxy.
    big = [{"name": "b", "mimeType": "x/y", "buffer": b"b" * (18 << 20)}]
    step("upload 18 MB", lambda: (page.set_input_files("#u", files=big, timeout=60000), is_(page.evaluate("document.querySelector('#u').files[0].size"), 18 << 20))[-1])

    def upload():
        mine = os.path.join(WORK, "mine.txt")
        with open(mine, "w", encoding="utf-8") as f:
            f.write("my file")
        with page.expect_file_chooser() as c:
            page.click("#u")
        c.value.set_files(mine)
        return is_(page.evaluate("document.querySelector('#u').files[0].text()"), "my file")

    step("upload the agent's own file", upload)

    def popup():
        with page.expect_popup() as e:
            page.click("#p")
        e.value.wait_for_load_state()
        text = e.value.locator("#in").inner_text()
        e.value.close()
        return is_(text, "Welcome")

    step("pop-up", popup)

    def dialog():
        page.once("dialog", lambda d: d.accept())
        return is_(page.evaluate("confirm('?')"), True)

    step("dialog", dialog)

    def response():
        with page.expect_response("**/app.json") as e:
            page.evaluate("fetch('/app.json').then(r=>r.text())")
        r = e.value
        names = {k.lower() for k in [*r.all_headers(), *r.request.all_headers()]}
        return is_((r.json(), "cookie" in names or "set-cookie" in names), ({"a": 1}, False))

    step("response without cookies", response)
    step("console", lambda: page.evaluate("console.log('hello')"))
    step("reload, back, forward", lambda: (page.reload(), page.goto(SITE + "/v/plain/home"), page.go_back(), page.go_forward(), is_(page.inner_text("#in"), "Welcome"))[-1])

    def tab():
        t = context.new_page()
        t.goto(SITE + "/app")
        t.bring_to_front()
        who = t.locator("#who").inner_text()
        t.close()
        return is_(who, "signed in")

    step("new tab", tab)
    step("viewport and media", lambda: (page.set_viewport_size({"width": 500, "height": 400}), page.emulate_media(media="print"), is_(page.evaluate("innerWidth"), 500))[-1])
    step("set_content", lambda: (page.set_content("<p id=z>z"), is_(page.inner_text("#z"), "z"))[-1])
    step("init script and binding", lambda: (page.expose_function("plus", lambda x: x + 1), page.add_init_script("window.k=1"), page.goto(SITE + "/app"), is_(page.evaluate("plus(window.k)"), 2))[-1])

    # What must not work, with an error that says so.
    def refused(name, job):
        try:
            job()
            out[f"refused: {name}"] = "it worked"
        except Exception as e:  # noqa: BLE001
            out[f"refused: {name}"] = "ok" if "Refused by the login browser" in str(e) else str(e)[:400]

    refused("cookies", context.cookies)
    refused("storage_state", context.storage_state)
    refused("new context", lambda: browser.new_context(ignore_https_errors=True))
    refused("route", lambda: page.route("**/*", lambda r: r.continue_()))
    refused("file address", lambda: page.goto("file:///etc/passwd"))
    refused("chrome address", lambda: page.goto("chrome://version"))
    refused("CDP session", lambda: context.new_cdp_session(page))
    refused("browser tracing", lambda: browser.start_tracing(page=page))

    browser.close()
    browser = p.chromium.connect_over_cdp(URL)
    step("connect again", lambda: is_(len(browser.contexts[0].pages), 1))
    step("still signed in", lambda: (browser.contexts[0].pages[0].goto(SITE + "/app"), is_(browser.contexts[0].pages[0].locator("#who").inner_text(), "signed in"))[-1])
    # The last tab: does the session outlive it?
    step("close the only tab, then open one", lambda: (browser.contexts[0].pages[0].close(), is_(browser.contexts[0].new_page().goto(SITE + "/app").status, 200))[-1])
    browser.close()

print(json.dumps(out))
