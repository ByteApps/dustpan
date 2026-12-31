"""Answers the page's own questions and messages (tell() and ask() in app.js) in tests.

``on_dialog(page, handler)`` stands in for ``page.on("dialog", handler)``: the handler gets an
object with ``type`` ("confirm" or "alert"), ``message``, ``accept()`` and ``dismiss()``. The
answer is a real mouse click on the button, once it is enabled. A handler that answers neither
way leaves the dialog open for the test.

Like with a native dialog, a call such as ``page.click()`` or ``page.evaluate()`` returns only
when the dialogs it opened are answered and the work that waited for them is done.

A native dialog is always a failure: suites end through ``native_dialogs()``, see _suite_exit.py.

Call it before ``page.goto()``. By default a button can be used after 20 ms instead of 700
(only in test mode); ``quick=False`` keeps the real time.
"""

from __future__ import annotations

import json
import re
import time

from greenlet import getcurrent  # Playwright runs each event handler in one of its own
from playwright.sync_api import Error as PlaywrightError

_MARK = "__PAGE_DIALOG__"
_native: list[str] = []
_failed: list[str] = []
_WIF = re.compile(r"\b[5KLc9][1-9A-HJ-NP-Za-km-z]{50,51}\b")

# Reports every dialog when it opens. An event handler for a console message can use the page
# while a page.evaluate() waits; the callback of page.expose_binding() cannot.
_WATCH = """(() => {
  if (window.__dialogWatch) return;
  window.__dialogWatch = true;
  const show = HTMLDialogElement.prototype.showModal, log = console.log.bind(console);
  HTMLDialogElement.prototype.showModal = function () {
    show.call(this);
    window.__dialogNew = true;
    log(%s + JSON.stringify({ type: document.getElementById('dialogYes').hidden ? 'alert' : 'confirm',
      message: document.getElementById('dialogText').textContent }));
  };
})()""" % json.dumps(_MARK)

_OPEN = "() => !!document.querySelector('dialog[open]')"
_NEW = "() => { const shown = window.__dialogNew; window.__dialogNew = false; return !!shown; }"
# No dialog, and what waited for the answer has gone on: Create or Combine is not busy.
_SETTLED = """() => !document.querySelector('dialog[open]') &&
  !['createPsbt', 'combinePsbt'].some(id => (document.getElementById(id) || {}).disabled)"""
_WRAPPED = ("click", "evaluate", "select_option", "goto", "reload", "press", "set_input_files", "fill", "check", "uncheck")


def native_dialogs() -> list[str]:
    """What went wrong: native dialogs, page dialogs that could not be answered or show a key."""
    return [f"native dialog: {m}" for m in _native] + _failed


class PageDialog:
    def __init__(self, page, click, type, message):
        self._page, self._click = page, click
        self.type, self.message = type, message
        self.answered = False

    def _answer(self, button):
        self.answered = True
        try:
            self._click(button, timeout=10000)
        except PlaywrightError as e:
            if not self._page.is_closed():
                _failed.append(f"dialog not answered: {self.message[:80]!r}: {str(e).splitlines()[0]}")

    def accept(self):
        self._answer("#dialogYes" if self.type == "confirm" else "#dialogNo")

    def dismiss(self):
        self._answer("#dialogNo")


def fail_on_native(page) -> None:
    def native(d):
        _native.append(f"{d.type}: {d.message[:80]!r}")
        d.dismiss()
    page.on("dialog", native)


def on_dialog(page, handler, quick=True) -> None:
    """See above. A second call for the same page replaces the handler."""
    if hasattr(page, "_dialog_state"):
        page._dialog_state["handler"] = handler
        return
    raw = {name: getattr(page, name) for name in _WRAPPED}
    wait_for_function, wait = page.wait_for_function, page.wait_for_timeout
    state = page._dialog_state = {"handler": handler, "answering": set(), "left": False}

    def on_console(m):
        if not m.text.startswith(_MARK):
            return
        d = PageDialog(page, raw["click"], **json.loads(m.text[len(_MARK):]))
        if _WIF.search(d.message):
            _failed.append("a private key in a dialog")
        state["left"] = False
        state["answering"].add(getcurrent())
        try:
            state["handler"](d)
        finally:
            state["answering"].discard(getcurrent())
        state["left"] = not d.answered

    def settle():
        """Wait like a call that a native dialog holds up."""
        if getcurrent() in state["answering"] or state["left"]:
            return
        try:
            while raw["evaluate"](_NEW):  # a further question can follow an answer
                end = time.monotonic() + 20
                while raw["evaluate"](_OPEN):
                    if state["left"]:
                        return
                    if time.monotonic() > end:
                        _failed.append("a dialog stayed open for 20 seconds: " + raw["evaluate"]("() => document.getElementById('dialogText').textContent")[:80])
                        return
                    wait(20)
                wait(30)
                wait_for_function(_SETTLED, timeout=1500)
                wait(20)
        except PlaywrightError:
            pass  # the page is gone, held up by the test itself, or its dialog is left open

    def wrap(name):
        def call(*args, **kwargs):
            result = raw[name](*args, **kwargs)
            settle()
            return result
        return call

    fail_on_native(page)
    page.on("console", on_console)
    script = ("window.__DIALOG_WAIT_MS__ = 20;" if quick else "") + _WATCH
    page.add_init_script(script)
    if page.url != "about:blank":
        raw["evaluate"](f"() => {{ {script} }}")
    for name in _WRAPPED:
        setattr(page, name, wrap(name))
