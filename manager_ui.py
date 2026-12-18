"""Small curses setup interface; runtime proxy controls stay in MetaCubeXD."""

import copy
import curses
from datetime import datetime, timezone
import textwrap
import unicodedata

from sub_manager import Controller, error_message, parse_headers, endpoint


# Keep the terminal's own foreground and background, including over SSH.
ACCENT, GOOD, BAD, SELECT = range(1, 5)
_colors = {}


def init_style():
    _colors.clear()
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    try:
        if not curses.has_colors():
            return
        curses.use_default_colors()
        for pair, color in (
            (ACCENT, curses.COLOR_CYAN),
            (GOOD, curses.COLOR_GREEN),
            (BAD, curses.COLOR_RED),
        ):
            curses.init_pair(pair, color, -1)
            _colors[pair] = curses.color_pair(pair)
        if curses.COLORS >= 256:
            curses.init_pair(SELECT, 231, 24)
            _colors[SELECT] = curses.color_pair(SELECT)
    except curses.error:
        _colors.clear()


def style(pair):
    fallback = curses.A_REVERSE if pair == SELECT else curses.A_BOLD
    return _colors.get(pair, fallback)


def cells(char):
    if unicodedata.combining(char):
        return 0
    return 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1


def fit(text, limit, tail=False):
    """Clip by terminal cells, keeping the input cursor end visible when editing."""
    used, output = 0, []
    for char in reversed(text) if tail else text:
        if unicodedata.category(char).startswith("C"):
            char = " "
        size = cells(char)
        if used + size > limit:
            if not tail and limit:
                while output and used >= limit:
                    used -= cells(output.pop())
                output.append("…")
            break
        output.append(char)
        used += size
    return "".join(reversed(output) if tail else output)


def put(screen, y, text, attr=0, *, x=0, limit=None):
    height, width = screen.getmaxyx()
    if not (0 <= y < height and 0 <= x < width - 1):
        return
    available = width - x - 1
    if limit is not None:
        available = min(available, limit)
    if available <= 0:
        return
    try:
        screen.addstr(y, x, fit(str(text), available), attr)
    except curses.error:
        pass  # The terminal can resize between measuring and drawing.


def frame(screen, title, badge="", badge_attr=0):
    screen.erase()
    height, columns = screen.getmaxyx()
    width = min(columns - (4 if columns >= 50 else 2), 96)
    left = (columns - width) // 2
    top = 1 if height >= 15 else 0
    if height < 9 or width < 33:
        put(screen, 0, "Enlarge terminal (35 x 9 minimum)")
        put(screen, 1, "q   back/quit")
        screen.refresh()
        return None
    put(screen, top, "MIHOMO", style(ACCENT) | curses.A_BOLD, x=left)
    put(screen, top, "/", curses.A_DIM, x=left + 7)
    space = width - 9
    if badge:
        space -= len(badge) + 1
        put(screen, top, badge, badge_attr, x=left + width - len(badge))
    put(screen, top, title, curses.A_BOLD, x=left + 9, limit=space)
    put(screen, top + 1, "─" * width, curses.A_DIM, x=left)
    return left, width, top + 2


def shortcuts(screen, y, left, width, hints):
    """Give the key and its action distinct weights and keep each pair together."""
    if isinstance(hints, str):
        put(screen, y, hints, style(ACCENT), x=left, limit=width)
        return
    used = sum(len(k) + 1 + len(v) for k, v in hints)
    gap = max(1, min(3, (width - used) // max(1, len(hints) - 1)))
    x = left
    for key, action in hints:
        length = len(key) + 1 + len(action)
        if x + length > left + width:
            break
        put(screen, y, key, style(ACCENT) | curses.A_BOLD, x=x)
        put(screen, y, action, x=x + len(key) + 1)
        x += length + gap


def draw_list(
    screen, title, rows, selected, hints, status="", *,
    detail="", badge="", badge_attr=0, empty="",
):
    layout = frame(screen, title, badge, badge_attr)
    if not layout:
        return False
    left, width, top = layout
    height = screen.getmaxyx()[0]
    bottom = height - (2 if height >= 15 else 1)
    line = bottom - 2 - bool(detail)
    if height >= 15:
        top += 1
    space = line - top
    start = max(0, min(selected - space // 2, len(rows) - space))
    for i, row in enumerate(rows[start : start + space], start):
        y = top + i - start
        label, value = row if isinstance(row, tuple) else (row, "")
        selected_row = i == selected
        attr = style(SELECT) | curses.A_BOLD if selected_row else 0
        if selected_row:
            put(screen, y, " › " + " " * (width - 3), attr, x=left)
        value = fit(value, width // 2)
        size = sum(map(cells, value))
        put(screen, y, label, attr, x=left + 3, limit=width - 5 - size)
        if value:
            tint = style(GOOD) if value.startswith("Active") else curses.A_DIM
            put(screen, y, value, attr or tint, x=left + width - size - 1)
    if not rows and empty:
        y = top + (space - 1) // 2
        put(screen, y, empty, curses.A_BOLD, x=left + (width - len(empty)) // 2)
    put(screen, line, "─" * width, curses.A_DIM, x=left)
    if len(rows) > space:
        count = f" {selected + 1} / {len(rows)} "
        put(screen, line, count, style(ACCENT), x=left + width - len(count) - 1)
    if detail:
        put(screen, line + 1, detail, curses.A_DIM, x=left, limit=width)
    failed = any(
        s in status.lower() for s in ("failed", "unavailable", "error", "rejected")
    )
    put(screen, bottom - 1, status, style(BAD) if failed else 0, x=left, limit=width)
    shortcuts(screen, bottom, left, width, hints)
    screen.refresh()
    return True


def prompt(screen, label, value="", secret=False):
    # Existing secrets are never copied into the editable text buffer.
    text = "" if secret else str(value)
    while True:
        layout = frame(screen, "Input")
        if layout:
            left, width, top = layout
            # Long confirmation questions need a second line on small terminals.
            for i, part in enumerate(textwrap.wrap(label, width, max_lines=2)):
                put(screen, top + i, part, curses.A_BOLD, x=left, limit=width)
            shown = fit("*" * len(text) if secret else text, width - 4, tail=True)
            put(screen, top + 2, " › ", style(ACCENT), x=left)
            put(screen, top + 2, shown, x=left + 3)
            caret = left + 3 + sum(map(cells, shown))
            put(screen, top + 2, " ", curses.A_REVERSE, x=caret)
            put(screen, top + 3, "─" * width, curses.A_DIM, x=left)
            if secret:
                hint = "Blank keeps current · - clears" if value else "Input hidden"
                put(screen, top + 4, hint, curses.A_DIM, x=left)
            hints = [("Enter", "OK"), ("Esc", "Cancel"), ("^U", "Clear")]
            shortcuts(screen, top + 5, left, width, hints)
            screen.refresh()
        key = screen.get_wch()
        if key == "\x1b":
            return None
        if not layout:
            continue
        if key in ("\n", "\r", curses.KEY_ENTER):
            if secret:
                return value if not text else "" if text == "-" else text
            return text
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
                (n, headers[n] if n.lower() == "user-agent" else "Hidden")
                for n in names
            ],
            cursor,
            [("n", "Add"), ("e", "Edit"), ("d", "Del"), ("s", "Save"), ("q", "Back")],
            empty="No custom headers",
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
    status = "Save, then press R to reload"
    while True:
        overrides = draft["overrides"]
        cors = overrides.get("external-controller-cors", {})
        rows = [
            ("Request headers", str(len(draft["headers"])) + " configured"),
            ("Controller URL", draft.get("controller_url") or "Automatic"),
            ("Listener", overrides.get("external-controller") or "Unset"),
            ("Secret", "Set" if overrides.get("secret") else "Empty"),
            ("CORS origins", ", ".join(cors.get("allow-origins", [])) or "None"),
            ("Private network", "On" if cors.get("allow-private-network") else "Off"),
        ]
        ready = draw_list(
            screen,
            "Local settings",
            rows,
            cursor,
            [("Enter", "Edit"), ("s", "Save"), ("q", "Cancel")],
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
            return True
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
                    rows[cursor][0],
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
        "↑↓  Move selection (or j/k)",
        "n   Add a subscription",
        "e   Edit its name or source",
        "d   Remove subscription",
        "h   Edit request headers",
        "u   Update subscription",
        "U   Update all subscriptions",
        "a   Validate and activate",
        "s   Edit local settings",
        "r   Check controller",
        "R   Reload active profile",
        "q   Quit or go back",
    ]
    cursor = 0
    while True:
        draw_list(
            screen, "Help", rows, cursor, [("↑↓", "Scroll"), ("q", "Back")],
            "Switch nodes in MetaCubeXD",
        )
        key = screen.get_wch()
        if key in ("q", "\x1b", "\n"):
            return
        if key in (curses.KEY_DOWN, "j"):
            cursor = min(len(rows) - 1, cursor + 1)
        elif key in (curses.KEY_UP, "k"):
            cursor = max(0, cursor - 1)


def activity(message):
    action, _, timestamp = message.partition(" ")
    if action in ("Applied", "Downloaded"):
        try:
            when = datetime.fromisoformat(timestamp).astimezone(timezone.utc)
            return f"{action}  {when:%Y-%m-%d %H:%M} UTC"
        except ValueError:
            pass
    return message


def subscriptions_view(screen, manager, cursor, status):
    width = screen.getmaxyx()[1]
    active = manager.settings.get("active")
    online = manager.status.startswith("Controller online")
    badge = "● Online" if online else "○ Offline"
    if online and width >= 65:
        badge += "  " + manager.status.partition(": ")[2][:24]
    rows = []
    for sub in manager.subscriptions:
        cached = manager.cached(sub).exists()
        state = "Cached" if cached else "No cache"
        if sub["name"] == active:
            state = "Active · " + ("Empty" if not cached and width < 36 else state)
        rows.append((sub["name"], state))
    detail = ""
    if rows:
        selected = manager.subscriptions[cursor]
        detail = activity(
            selected.get("last_download") or manager.settings.get("last_apply", "")
        )
        hints = [
            ("n", "New"), ("u", "Get" if width < 40 else "Update"),
            ("a", "Apply"), ("?", "Help"), ("q", "Quit"),
        ]
        if width >= 64:
            hints.insert(3, ("s", "Settings"))
        if width >= 78:
            hints.insert(0, ("↑↓", "Move"))
    else:
        hints = [("n", "New"), ("s", "Settings"), ("?", "Help"), ("q", "Quit")]
    if not status:
        if not online:
            status = manager.status
        elif rows:
            status = "Active profile  " + (active or "None")
        else:
            status = "Press n to add a subscription"
    return draw_list(
        screen, "Subscriptions", rows, cursor, hints, status,
        detail=detail, badge=badge, badge_attr=style(GOOD if online else BAD),
        empty="No subscriptions yet",
    )


def run(screen, manager):
    init_style()
    cursor, status = 0, ""
    manager.refresh_status()
    while True:
        subscriptions = manager.subscriptions
        cursor = max(0, min(cursor, len(subscriptions) - 1))
        sub = subscriptions[cursor] if subscriptions else None
        ready = subscriptions_view(screen, manager, cursor, status)
        key = screen.get_wch()
        if key in ("q", "\x1b"):
            return
        if not ready:
            continue
        status = ""
        try:
            if key in (curses.KEY_DOWN, "j"):
                cursor = min(len(subscriptions) - 1, cursor + 1)
            elif key in (curses.KEY_UP, "k"):
                cursor = max(0, cursor - 1)
            elif key == "s":
                if settings(screen, manager):
                    status = "Settings saved. Press R to reload."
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
                    if key == "n":
                        cursor = len(manager.subscriptions) - 1
                    status = "Saved. Press u to update, then a to apply."
            elif key == "d" and sub:
                if confirm(
                    screen, "Remove subscription and keep its cache?"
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
                if confirm(screen, "Validate and activate this subscription?"):
                    draw_list(screen, "Validating and applying", [], 0, "Please wait")
                    status = manager.activate(sub)
            elif key == "R":
                if confirm(screen, "Reload the active profile with local settings?"):
                    draw_list(screen, "Validating and reloading", [], 0, "Please wait")
                    status = manager.activate()
            elif key == "r":
                status = manager.refresh_status()
            elif key == "?":
                help_screen(screen)
        except Exception as exc:
            status = error_message(exc)
