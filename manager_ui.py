"""Small curses setup interface; runtime proxy controls stay in MetaCubeXD."""

import copy
import curses
import unicodedata

from sub_manager import Controller, error_message, parse_headers, endpoint


def put(screen, y, text, attr=0):
    height, width = screen.getmaxyx()
    if not 0 <= y < height:
        return
    used, output = 0, []
    for char in str(text):
        if unicodedata.category(char).startswith("C"):
            char = " "
        size = 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        if used + size >= width:
            break
        output.append(char)
        used += size
    try:
        screen.addstr(y, 0, "".join(output), attr)
    except curses.error:
        pass  # Terminal may resize between measuring and drawing.


def draw_list(screen, title, rows, selected, hints, status=""):
    screen.erase()
    height, width = screen.getmaxyx()
    if height < 9 or width < 35:
        put(screen, 0, "Enlarge terminal (35 x 9 minimum)")
        put(screen, 1, "q: back/quit")
        screen.refresh()
        return False
    put(screen, 0, title, curses.A_BOLD)
    space = height - 5
    start = max(0, selected - space + 1)
    for i, row in enumerate(rows[start : start + space], start):
        put(screen, 2 + i - start, row, curses.A_REVERSE if i == selected else 0)
    put(screen, height - 3, hints)
    put(screen, height - 2, status)
    screen.refresh()
    return True


def prompt(screen, label, value="", secret=False):
    # Existing secrets are never copied into the editable text buffer.
    text = "" if secret else str(value)
    while True:
        screen.erase()
        put(screen, 0, label, curses.A_BOLD)
        put(screen, 2, ("*" * len(text)) if secret else text)
        hint = "Enter: save  Esc: cancel  Ctrl-U: clear"
        if secret:
            hint = "Blank: keep  -: clear  Esc: cancel"
            put(screen, 3, "Current: " + ("[set]" if value else "[empty]"))
        put(screen, 5, hint)
        screen.refresh()
        key = screen.get_wch()
        if key in ("\n", "\r", curses.KEY_ENTER):
            return (
                (value if not text else "" if text == "-" else text) if secret else text
            )
        if key == "\x1b":
            return None
        if key in (curses.KEY_BACKSPACE, "\x7f", "\b"):
            text = text[:-1]
        elif key == "\x15":
            text = ""
        elif isinstance(key, str) and key.isprintable():
            text += key


def confirm(screen, label):
    return prompt(screen, label + " (type yes)") == "yes"


def edit_headers(screen, current):
    headers = dict(current)
    cursor = 0
    while True:
        names = list(headers)
        cursor = max(0, min(cursor, len(names) - 1))
        ready = draw_list(
            screen,
            "Request headers",
            [
                n + ": " + (headers[n] if n.lower() == "user-agent" else "[set]")
                for n in names
            ],
            cursor,
            "n: add  e: edit  d: delete  s: save  q: cancel",
        )
        key = screen.get_wch()
        if key in ("q", "\x1b"):
            return None
        if not ready:
            continue
        if key == "s":
            return headers
        if key in (curses.KEY_DOWN, "j"):
            cursor = min(len(names) - 1, cursor + 1)
        elif key in (curses.KEY_UP, "k"):
            cursor = max(0, cursor - 1)
        elif key == "d" and names:
            del headers[names[cursor]]
        elif key == "n" or (key == "e" and names):
            old_name = names[cursor] if key == "e" else ""
            name = prompt(screen, "Header name", old_name)
            if not name:
                continue
            value = prompt(
                screen,
                "Header value",
                headers.get(old_name, ""),
                secret=name.lower() != "user-agent",
            )
            if value is None:
                continue
            parsed = parse_headers([name + ": " + value])
            headers = {
                k: v
                for k, v in headers.items()
                if k.lower() not in (old_name.lower(), name.lower())
            }
            headers.update(parsed)


def settings(screen, manager):
    draft = copy.deepcopy(manager.settings)
    cursor = 0
    status = "Save settings, then use a/Apply or R/Reload to apply controller changes"
    while True:
        overrides = draft["overrides"]
        cors = overrides.get("external-controller-cors", {})
        rows = [
            "Default request headers (per-subscription headers override these)",
            "Controller connection URL: "
            + (draft.get("controller_url") or "automatic"),
            "Controller listener: " + overrides.get("external-controller", ""),
            "Controller secret: " + ("[set]" if overrides.get("secret") else "[empty]"),
            "CORS origins: " + ", ".join(cors.get("allow-origins", [])),
            "CORS private network: " + str(cors.get("allow-private-network", False)),
        ]
        ready = draw_list(
            screen,
            "Local settings",
            rows,
            cursor,
            "Enter: edit  s: save  q: cancel",
            status,
        )
        key = screen.get_wch()
        if key in ("q", "\x1b"):
            return
        if not ready:
            continue
        if key in (curses.KEY_DOWN, "j"):
            cursor = min(len(rows) - 1, cursor + 1)
        elif key in (curses.KEY_UP, "k"):
            cursor = max(0, cursor - 1)
        elif key == "s":
            endpoint(overrides)
            Controller(overrides, draft.get("controller_url", ""))
            manager.settings = draft
            manager.save()
            return
        elif key in ("\n", "\r", curses.KEY_ENTER):
            if cursor == 0:
                result = edit_headers(screen, draft["headers"])
                if result is not None:
                    draft["headers"] = result
            elif cursor in (1, 2, 3):
                target = draft if cursor == 1 else overrides
                field = ["", "controller_url", "external-controller", "secret"][cursor]
                value = prompt(
                    screen,
                    rows[cursor].split(":", 1)[0],
                    target.get(field, ""),
                    secret=cursor == 3,
                )
                if value is not None:
                    target[field] = value
            elif cursor == 4:
                value = prompt(
                    screen,
                    "Allowed origins, separated by commas",
                    ",".join(cors.get("allow-origins", [])),
                )
                if value is not None:
                    overrides.setdefault("external-controller-cors", {})[
                        "allow-origins"
                    ] = [x.strip() for x in value.split(",") if x.strip()]
            elif cursor == 5:
                overrides.setdefault("external-controller-cors", {})[
                    "allow-private-network"
                ] = not cors.get("allow-private-network", False)


def help_screen(screen):
    rows = [
        "n: Add a subscription",
        "e: Edit its name or source",
        "d: Remove an inactive subscription",
        "h: Set subscription request headers",
        "u: Download selected subscription",
        "U: Download all subscriptions",
        "a: Validate and activate selected cache",
        "s: Edit shared/local settings",
        "r: Refresh controller status",
        "R: Apply settings to active snapshot",
        "q: Quit or go back",
        "Node controls: use MetaCubeXD",
    ]
    cursor = 0
    while True:
        draw_list(screen, "Help", rows, cursor, "Up/Down: scroll  q: back")
        key = screen.get_wch()
        if key in ("q", "\x1b", "\n"):
            return
        if key in (curses.KEY_DOWN, "j"):
            cursor = min(len(rows) - 1, cursor + 1)
        elif key in (curses.KEY_UP, "k"):
            cursor = max(0, cursor - 1)


def run(screen, manager):
    curses.curs_set(0)
    cursor, status = 0, manager.refresh_status()
    while True:
        subscriptions = manager.subscriptions
        cursor = max(0, min(cursor, len(subscriptions) - 1))
        active = manager.settings.get("active") or "none"
        rows = [
            ("[active snapshot] " if sub["name"] == active else "")
            + sub["name"]
            + (" [cached]" if manager.cached(sub).exists() else "")
            for sub in subscriptions
        ] or ["No subscriptions. Press n to add one, s for setup."]
        sub = subscriptions[cursor] if subscriptions else None
        detail = sub.get("last_download", "") if sub else ""
        title = "Subscriptions | Active: " + active
        ready = draw_list(
            screen,
            title,
            rows,
            cursor,
            "n:new u:fetch a:apply ?:help q:quit",
            status or detail,
        )
        # Put the selected entry's download result alongside the persistent apply result.
        if ready:
            put(screen, 1, detail or manager.settings.get("last_apply", ""))
            screen.refresh()
        key = screen.get_wch()
        if key in ("q", "\x1b"):
            return
        if not ready:
            continue
        try:
            if key in (curses.KEY_DOWN, "j"):
                cursor = min(len(subscriptions) - 1, cursor + 1)
            elif key in (curses.KEY_UP, "k"):
                cursor = max(0, cursor - 1)
            elif key == "s":
                settings(screen, manager)
                status = (
                    "Settings saved or cancelled; controller changes apply on reload"
                )
            elif key == "n" or (key == "e" and sub):
                name = prompt(
                    screen, "Subscription name", sub["name"] if key == "e" else ""
                )
                if name is None:
                    continue
                source = prompt(
                    screen,
                    "Subscription URL or local path",
                    sub["source"] if key == "e" else "",
                    secret=True,
                )
                if source is not None:
                    manager.edit_subscription(
                        cursor if key == "e" else None, name, source
                    )
                    status = (
                        "Subscription saved; fetch before applying a changed source"
                    )
            elif key == "d" and sub:
                if confirm(
                    screen, "Remove subscription entry? Cached files will remain"
                ):
                    manager.remove(cursor)
                    status = "Subscription removed"
            elif key == "h" and sub:
                headers = edit_headers(screen, sub.get("headers", {}))
                if headers is not None:
                    sub["headers"] = headers
                    manager.save()
                    status = "Subscription headers saved"
            elif key in ("u", "U") and sub:
                targets = subscriptions if key == "U" else [sub]
                results = []
                for target in targets:
                    draw_list(
                        screen, "Downloading " + target["name"], [], 0, "Please wait"
                    )
                    try:
                        results.append(target["name"] + ": " + manager.download(target))
                    except Exception as exc:
                        results.append(target["name"] + ": " + error_message(exc))
                status = "; ".join(results)
            elif key == "a" and sub:
                if confirm(screen, "Validate and activate selected subscription?"):
                    draw_list(screen, "Validating and applying", [], 0, "Please wait")
                    status = manager.activate(sub)
            elif key == "R":
                if confirm(screen, "Apply local settings to the active snapshot?"):
                    draw_list(screen, "Validating and reloading", [], 0, "Please wait")
                    status = manager.activate()
            elif key == "r":
                status = manager.refresh_status()
            elif key == "?":
                help_screen(screen)
        except Exception as exc:
            status = error_message(exc)
