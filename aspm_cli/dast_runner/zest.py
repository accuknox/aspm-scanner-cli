"""Turn a recorded browser login (Zest script) into the scanner's browser-login steps, TOTP fields included."""
import json
import os
import re

_CLICK = "ZestClientElementClick"
_SEND_KEYS = "ZestClientElementSendKeys"
_SCROLL = "ZestClientElementScrollTo"
_CLEAR = "ZestClientElementClear"
_WAIT = "ZestClientWaitForMsec"
_SUBMIT = "ZestClientElementSubmit"
_STEP_MIN_TIMEOUT_MS = 30000
_LAUNCH = "ZestClientLaunch"

_CSS_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]*$")


def _code(value):
    """A typed one-time code without the space or dash some apps show in it ("123 456")."""
    value = str(value or "")
    return re.sub(r"[\s-]", "", value) if re.fullmatch(r"\d+[\s-]\d+", value.strip()) else value


def _same_element(a, b):
    return a.get("type") == b.get("type") and a.get("element") == b.get("element")


def _collapse_totp_fields(steps):
    """If multiple TOTP_FIELD steps exist, keep only the first one.

    Most modern sites auto-fill remaining OTP boxes after the first digit
    is entered, so sending keys to all 6 boxes causes input errors.
    """
    result = []
    totp_seen = False
    for step in steps:
        if step.get("type") == "TOTP_FIELD":
            if totp_seen:
                continue
            totp_seen = True
        result.append(step)
    if len(result) < len(steps):
        print(f"[+] Collapsed {len(steps) - len(result) + 1} TOTP fields → keeping only the first")
    return result


def _to_selector(sel_type, element):
    """Map a Zest (type, element) selector to a single-key DAST step selector dict."""
    sel_type = (sel_type or "").lower().replace(" ", "").replace("_", "")
    if sel_type in ("cssselector", "css"):
        return {"cssSelector": element}
    if sel_type == "xpath":
        return {"xpath": element}
    if sel_type == "id":
        if _CSS_IDENT_RE.match(element):
            return {"cssSelector": f"#{element}"}
        return {"cssSelector": f"[id='{element}']"}
    if sel_type == "name":
        return {"cssSelector": f'[name="{element}"]'}
    if sel_type == "classname":
        return {"cssSelector": f".{element}"}
    if sel_type == "tagname":
        return {"cssSelector": element}
    if sel_type == "linktext":
        return {"xpath": f'//a[normalize-space(.)="{element}"]'}
    if sel_type == "partiallinktext":
        return {"xpath": f'//a[contains(normalize-space(.), "{element}")]'}
    return {"xpath": element}


def _submit_with_auto_steps(steps):
    """Let the scanner submit the password itself, in place of the recorded submit.

    Without an AUTO_STEPS step the scanner presses Enter in the password field after the last step. The login page is gone
    by then, so a login that worked is reported as failed.
    """

    def selector(step):
        return step.get("cssSelector") or step.get("xpath") or ""

    code = next((i for i, s in enumerate(steps) if s["type"] in ("TOTP_FIELD", "CUSTOM_FIELD")), len(steps))
    typed = [i for i, s in enumerate(steps[:code]) if s["type"] in ("USERNAME", "PASSWORD")]
    if not any(steps[i]["type"] == "PASSWORD" for i in typed):
        return steps
    fields = {selector(steps[i]) for i in typed}
    start = typed[-1] + 1
    clicks = [i for i in range(start, code) if steps[i]["type"] in ("CLICK", "RETURN")]
    buttons = [i for i in clicks if selector(steps[i]) not in fields]
    # shortcut: the submit is told by its selector; if a login still fails on the wrong click, match the page's button text
    submit = next(
        (
            i
            for pattern in (r"button|submit|log-?in|sign-?in", r"(^|[ />])(input|a)(\[\d+\])?$")
            for i in buttons
            if re.search(pattern, selector(steps[i]), re.I)
        ),
        buttons[-1] if buttons else None,
    )
    if submit is None:
        submit = next((i for i in clicks if steps[i]["type"] == "RETURN"), None)
    auto = {"description": "Submit login", "type": "AUTO_STEPS"}
    if submit is None:
        return [*steps[:start], auto, *steps[start:]]
    return [*steps[:submit], auto, *steps[submit + 1 :]]


def _timeout_ms(stmt, default_ms):
    if "waitForMsec" in stmt:
        try:
            return int(stmt["waitForMsec"])
        except (TypeError, ValueError):
            pass
    if "timeout" in stmt:
        try:
            return int(stmt["timeout"])
        except (TypeError, ValueError):
            pass
    if "timeoutInSeconds" in stmt:
        try:
            return int(stmt["timeoutInSeconds"]) * 1000
        except (TypeError, ValueError):
            pass
    return default_ms


class ZestLogin:
    def __init__(self, username=None, password=None, login_url=None, totp_secret=None, totp_digits=6):
        self.username, self.password, self.login_url = username, password, login_url
        self.totp_secret, self.totp_digits = totp_secret, totp_digits

    @staticmethod
    def dedupe_statements(zst):
        """Drop scrolls, collapse duplicate clicks, drop click-before-sendkeys, renumber.

        Zest recordings interleave SCROLL statements between CLICK and SEND_KEYS on
        the same element, so the click-before-sendkeys lookahead must skip scrolls
        to find the next interactive statement.
        """
        key = "statements" if "statements" in zst else "statement"
        raw = zst.get(key) or []

        def _next_non_scroll(idx):
            for j in range(idx + 1, len(raw)):
                if raw[j].get("elementType") != _SCROLL:
                    return raw[j]
            return None

        out = []
        for i, stmt in enumerate(raw):
            et = stmt.get("elementType")
            # Drop scrolls
            if et == _SCROLL:
                continue
            # Collapse duplicate consecutive clicks on same element
            if et == _CLICK and out and out[-1].get("elementType") == _CLICK and _same_element(out[-1], stmt):
                continue
            # Per-keystroke recordings emit Clear+SendKeys for every prefix; keep only the last value
            if et == _SEND_KEYS:
                nxt_key = next((r for r in raw[i + 1 :] if r.get("elementType") not in (_SCROLL, _CLEAR)), None)
                if nxt_key and nxt_key.get("elementType") == _SEND_KEYS and _same_element(stmt, nxt_key):
                    continue
            # Drop click immediately before sendkeys on same element (skipping scrolls)
            nxt = _next_non_scroll(i)
            if et == _CLICK and nxt and nxt.get("elementType") == _SEND_KEYS and _same_element(stmt, nxt):
                continue
            if "index" in stmt:
                stmt["index"] = len(out) + 1
            out.append(stmt)
        zst[key] = out
        return zst

    def zest_to_steps(self, zst_file_str, default_timeout_ms=1000):
        """Parse, dedupe, and convert a Zest source to DAST browser-auth steps.

        Accepts a JSON string, a dict (already parsed), or a Python repr of a
        dict (single-quoted). The repr case happens when the API path stores a
        dict in initial_data and it gets stringified into the k8s job env var.
        """
        if isinstance(zst_file_str, dict):
            zst = zst_file_str
        else:
            try:
                zst = json.loads(zst_file_str)
            except json.JSONDecodeError:
                # Fallback for stringified-dict (Python repr with single quotes)
                import ast

                zst = ast.literal_eval(zst_file_str)
        zst = self.dedupe_statements(zst)
        key = "statements" if "statements" in zst else "statement"
        statements = zst.get(key) or []

        # Pass 1: filter interactive, find last click, classify credentials
        interactive = []
        last_click_idx = -1
        classification = {}
        last_cred_idx = -1
        sendkey_idxs = []

        for s in statements:
            et = s.get("elementType")
            if et == _LAUNCH and not self.login_url and s.get("url"):
                self.login_url = s["url"]
            if et not in (_CLICK, _SEND_KEYS, _WAIT, _SUBMIT):
                continue
            idx = len(interactive)
            if et == _CLICK:
                last_click_idx = idx
            else:
                sendkey_idxs.append(idx)
                value = str(s.get("value", ""))
                value_low = value.lower()
                if self.password and value == self.password:
                    classification[idx] = "PASSWORD"
                    last_cred_idx = idx
                elif self.username and value == self.username:
                    classification[idx] = "USERNAME"
                    last_cred_idx = idx
                elif "{dastpass}" in value_low or "${pass" in value_low:
                    classification[idx] = "PASSWORD"
                    last_cred_idx = idx
                elif "{dastuser}" in value_low or "${user" in value_low:
                    classification[idx] = "USERNAME"
                    last_cred_idx = idx
            interactive.append(s)

        # Detect TOTP fields + assign defaults
        totp_set = set()
        if self.totp_secret:
            digits = int(self.totp_digits or 6)
            remaining = [
                i for i in sendkey_idxs
                if i > last_cred_idx and i not in classification and interactive[i].get("elementType") == _SEND_KEYS
            ]  # fmt: skip
            # Single full-value TOTP field
            for idx in remaining:
                value = _code(interactive[idx].get("value"))
                if value.isdigit() and len(value) == digits:
                    totp_set = {idx}
                    break
            # Contiguous single-digit TOTP fields
            if not totp_set and len(remaining) >= digits:
                for start in range(len(remaining) - digits + 1):
                    window = remaining[start : start + digits]
                    between = [interactive[k] for k in range(window[0], window[-1]) if k not in window]
                    if any(s.get("elementType") != _WAIT for s in between):
                        continue
                    if all(
                        str(interactive[k].get("value", "")).isdigit()
                        and len(str(interactive[k].get("value", ""))) == 1
                        for k in window
                    ):
                        totp_set = set(window)
                        break

        for i in sendkey_idxs:
            if i not in classification:
                classification[i] = "TOTP_FIELD" if i in totp_set else "CUSTOM_FIELD"

        # Pass 2: build steps
        last_action_idx = max((n for n, x in enumerate(interactive) if x.get("elementType") != _WAIT), default=-1)
        steps = []
        totp_seen = 0
        click_seen = 0
        custom_seen = 0

        for i, stmt in enumerate(interactive):
            et = stmt.get("elementType")
            if et == _SEND_KEYS:
                step_type = classification[i]
                value = str(stmt.get("value", ""))
                if step_type == "USERNAME":
                    step = {"description": "Fill Email", "type": step_type}
                elif step_type == "PASSWORD":
                    step = {"description": "Fill password", "type": step_type}
                elif step_type == "TOTP_FIELD":
                    totp_seen += 1
                    step = {"description": f"Enter TOTP Character {totp_seen}", "type": step_type}
                else:
                    custom_seen += 1
                    step = {
                        "description": f"Fill Custom Field {custom_seen}",
                        "type": "CUSTOM_FIELD",
                        "value": value,
                    }
            elif et == _SUBMIT:
                # Recorded form submit has no click; press Enter (last action only, trailing waits ignored).
                if i == last_action_idx and i > last_click_idx:
                    step = {"description": "Submit MFA", "type": "RETURN"}
                    step.update(_to_selector(stmt.get("type"), stmt.get("element")))
                    step["timeout"] = _timeout_ms(stmt, default_timeout_ms)
                    steps.append(step)
                continue
            elif et == _WAIT:
                step = {
                    "description": "Wait for page load",
                    "type": "WAIT",
                    "timeout": _timeout_ms(stmt, default_timeout_ms),
                }
                steps.append(step)
                continue
            else:
                click_seen += 1
                description = "Submit" if i == last_click_idx else f"Click {click_seen}"
                step = {"description": description, "type": "CLICK"}

            step.update(_to_selector(stmt.get("type"), stmt.get("element")))
            # First TOTP field uses actual recorded timeout, rest use 500ms
            if step.get("type") == "TOTP_FIELD" and totp_seen > 1:
                step["timeout"] = 500
            else:
                step["timeout"] = _timeout_ms(stmt, default_timeout_ms)
            steps.append(step)

        # Collapse multi-box TOTP: keep only the first TOTP field
        steps = _submit_with_auto_steps(_collapse_totp_fields(steps))
        totp_idx = next((n for n, st in enumerate(steps) if st["type"] == "TOTP_FIELD"), None)
        if totp_idx is not None:
            page_wait_ms = int(os.environ.get("DAST_AUTH_PAGE_LOAD_WAIT_MS", "60000"))
            steps.insert(totp_idx, {"description": "Wait for page load", "type": "WAIT", "timeout": page_wait_ms})
        for step in steps:
            if step["type"] not in ("WAIT", "AUTO_STEPS"):
                step["timeout"] = max(step["timeout"], _STEP_MIN_TIMEOUT_MS)

        return steps


def take_credentials(zest, username=None, password=None):
    """Read the login typed in a recording and put placeholders in its place.

    Returns (recording, username, password, whether a one-time code was typed). The password is the field that was typed
    with the given `password`, else the first one named like a password; the username is the field typed with the given
    `username`, else the one typed just before the password. So a field before them (tenant, company) stays as recorded.
    Recordings that name fields by position only are read in the order typed: username, password, then the code.
    A value corrected while recording counts as it was last typed.
    """
    key = "statements" if "statements" in zest else "statement"
    typed = {}
    for s in zest.get(key) or []:
        if s.get("elementType") == _SEND_KEYS and s.get("value"):
            typed.setdefault((s.get("type"), s.get("element")), []).append(str(s["value"]))
    fields = list(typed)

    def typed_with(value):
        return next((f for f in fields if value and typed[f][-1] == value), None)

    named = (  # "passcode" and "one-time-password" are the MFA code
        f for f in fields[1:]
        if re.search(r"pass|pwd", str(f[1]), re.I) and not re.search(r"otp|code|one.?time", str(f[1]), re.I)
    )  # fmt: skip
    pass_field = typed_with(password) or next(named, None) or (fields[1] if len(fields) > 1 else None)
    user_field = typed_with(username) or (fields[fields.index(pass_field) - 1] if pass_field in fields[1:] else None)
    if user_field is None and pass_field is None and fields:
        user_field = fields[0]
    logins = [f for f in (user_field, pass_field) if f]
    codes = [f for f in fields[fields.index(logins[-1]) + 1 :] if f not in logins] if logins else []
    values = [f and (None if re.fullmatch(r"\$?\{.*\}", typed[f][-1]) else typed[f][-1]) for f in (user_field, pass_field)]
    placeholders = {f: name for f, name in ((user_field, "{dastUser}"), (pass_field, "{dastPass}")) if f}
    statements = [
        {**s, "value": placeholders[(s.get("type"), s.get("element"))]}
        if s.get("elementType") == _SEND_KEYS and (s.get("type"), s.get("element")) in placeholders
        else s
        for s in zest.get(key) or []
    ]
    return {**zest, key: statements}, values[0], values[1], any(_code(typed[f][-1]).isdigit() for f in codes)
