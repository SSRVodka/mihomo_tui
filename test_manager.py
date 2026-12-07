import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import requests
import yaml
from sub_manager import (
    Manager,
    ManagerError,
    atomic_write,
    error_message,
    parse_headers,
)
from manager_ui import draw_list, prompt


PROFILE = {
    "proxies": [
        {"name": "Node", "type": "socks5", "server": "127.0.0.1", "port": 1080}
    ],
    "proxy-groups": [
        {"name": "Proxy", "type": "select", "proxies": ["Node", "DIRECT"]}
    ],
    "rules": ["MATCH,Proxy"],
    "mode": "rule",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/subscription":
            self.server.headers = dict(self.headers)
            self.reply(self.server.download_status, self.server.profile)
            return
        if self.headers.get("Authorization") != "Bearer " + self.server.secret:
            self.reply(401, {})
        elif self.path == "/version":
            self.reply(200, {"version": "test"})
        elif self.path == "/configs":
            self.reply(200, {"mode": self.server.mode})
        elif self.path == "/proxies":
            self.reply(
                200,
                {
                    "proxies": {
                        "Proxy": {
                            "type": "Selector",
                            "now": self.server.selection,
                            "all": ["Node", "DIRECT"],
                        }
                    }
                },
            )
        else:
            self.reply(404, {})

    def do_PUT(self):
        if self.headers.get("Authorization") != "Bearer " + self.server.secret:
            self.reply(401, {})
            return
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.startswith("/configs"):
            if self.server.reject:
                self.reply(400, {})
                return
            profile = yaml.safe_load(data["payload"])
            self.server.secret = profile.get("secret", "")
            self.server.mode = profile["mode"]
            self.server.selection = "DIRECT"
            self.server.applied = profile
            if self.server.fail_after_apply:
                self.server.fail_after_apply = False
                self.reply(500, {})
                return
        else:
            self.server.selection = data["name"]
        self.reply(200, {})


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.profile = copy.deepcopy(PROFILE)
        self.server.headers = {}
        self.server.download_status = 200
        self.server.secret = "old-test-key"
        self.server.mode = "global"
        self.server.selection = "Node"
        self.server.reject = self.server.fail_after_apply = False
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.original = yaml.safe_dump(
            {
                **PROFILE,
                "secret": self.server.secret,
                "external-controller": f"127.0.0.1:{self.server.server_port}",
                "external-controller-cors": {
                    "allow-origins": ["http://localhost:4777"]
                },
            }
        )
        atomic_write(self.directory / "Legacy.yaml", self.original)
        (self.directory / "config.yaml").symlink_to("Legacy.yaml")
        (self.directory / "subscriptions.txt").write_text(
            "Legacy | " + self.url + "/subscription\n"
        )
        self.manager = Manager(self.directory)
        self.validation = patch.object(self.manager, "validate", return_value=None)
        self.validation.start()
        self.addCleanup(self.validation.stop)

    def test_import_crud_and_private_settings(self):
        self.assertEqual(self.manager.settings["active"], "Legacy")
        self.manager.edit_subscription(None, "Second", "/tmp/profile.yaml")
        self.manager.subscriptions[1]["headers"] = {"Authorization": "private-test"}
        self.manager.save()
        reopened = Manager(self.directory)
        self.assertEqual(
            reopened.subscriptions[1]["headers"], {"Authorization": "private-test"}
        )
        self.assertEqual(reopened.path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ManagerError):
            reopened.edit_subscription(None, "Second", "duplicate")
        with self.assertRaises(ManagerError):
            reopened.remove(0)
        reopened.remove(1)
        self.assertEqual(len(Manager(self.directory).subscriptions), 1)

    def test_download_header_precedence_and_failure_preserves_cache(self):
        sub = self.manager.subscriptions[0]
        self.manager.settings["headers"] = {
            "User-Agent": "default",
            "Accept": "text/yaml",
        }
        sub["headers"] = {"user-agent": "subscription", "Authorization": "private-test"}
        self.manager.cli_headers = parse_headers(["USER-AGENT: session"])
        # The parser understands YAML; JSON is a YAML subset but format detection expects a profile key.
        with patch(
            "parser.SubscriptionParser._parse_content",
            side_effect=lambda text: (json.loads(text), None),
        ):
            self.manager.download(sub)
            received = requests.structures.CaseInsensitiveDict(self.server.headers)
            self.assertEqual(received["user-agent"], "session")
            self.assertEqual(received["authorization"], "private-test")
            self.assertEqual(received["accept"], "text/yaml")
            cached = self.manager.cache(sub).read_bytes()
            self.server.download_status = 403
            with self.assertRaises(requests.HTTPError) as caught:
                self.manager.download(sub)
            self.assertEqual(error_message(caught.exception), "HTTP 403")
            self.assertEqual(self.manager.cache(sub).read_bytes(), cached)
            self.server.download_status = 200
            self.manager.validate.side_effect = ManagerError("Kernel rejected profile")
            with self.assertRaises(ManagerError):
                self.manager.download(sub)
            self.assertEqual(self.manager.cache(sub).read_bytes(), cached)
        self.assertEqual(self.manager.active_path.read_text(), self.original)
        self.assertTrue(self.manager.active_path.is_symlink())

    def test_apply_overrides_preserves_selection_and_separates_snapshot(self):
        sub = self.manager.subscriptions[0]
        incoming = {
            **PROFILE,
            "secret": "provider-key",
            "external-controller": "0.0.0.0:9999",
        }
        atomic_write(self.manager.cache(sub), yaml.safe_dump(incoming))
        result = self.manager.activate(sub)
        self.assertIn("online", result)
        self.assertFalse(self.manager.active_path.is_symlink())
        active = yaml.safe_load(self.manager.active_path.read_text())
        self.assertEqual(active["secret"], "old-test-key")
        self.assertEqual(active["mode"], "global")
        self.assertEqual(self.server.selection, "Node")
        atomic_write(self.manager.cache(sub), "invalid later download")
        self.assertEqual(yaml.safe_load(self.manager.active_path.read_text()), active)
        self.assertEqual((self.directory / "last-good.yaml").read_text(), self.original)

    def test_partial_apply_with_new_secret_rolls_back(self):
        self.manager.settings["overrides"]["secret"] = "new-test-key"
        self.server.fail_after_apply = True
        with self.assertRaisesRegex(ManagerError, "Previous profile restored"):
            self.manager.activate()
        self.assertEqual(self.manager.active_path.read_text(), self.original)
        self.assertEqual(self.server.secret, "old-test-key")
        self.assertEqual(self.server.selection, "Node")
        self.assertEqual(
            self.manager.settings["last_apply"], "Imported existing configuration"
        )

    def test_validation_and_controller_errors_are_visible(self):
        self.manager.validate.side_effect = ManagerError("Kernel rejected profile")
        with self.assertRaisesRegex(ManagerError, "Kernel rejected"):
            self.manager.activate()
        self.assertTrue(self.manager.active_path.is_symlink())
        self.server.secret = "different-key"
        self.assertIn("HTTP 401", self.manager.refresh_status())
        self.assertNotIn("different-key", self.manager.refresh_status())

    def test_rejected_reload_keeps_disk_and_reports_recovery_failure(self):
        self.server.reject = True
        with self.assertRaisesRegex(ManagerError, "controller recovery failed"):
            self.manager.activate()
        self.assertEqual(self.manager.active_path.read_text(), self.original)
        self.assertEqual(self.manager.settings["active"], "Legacy")

    def test_editing_source_does_not_activate_old_cache(self):
        self.manager.edit_subscription(0, "Legacy", "/tmp/changed-source.yaml")
        self.assertFalse(self.manager.cached(self.manager.subscriptions[0]).exists())
        self.assertEqual(self.manager.active_path.read_text(), self.original)

    def test_first_setup_and_invalid_headers(self):
        empty = self.directory / "empty"
        manager = Manager(empty)
        self.assertEqual(manager.subscriptions, [])
        manager.edit_subscription(None, "First", "/tmp/first.yaml")
        self.assertEqual(Manager(empty).subscriptions[0]["name"], "First")
        for value in [
            "Bad Name: value",
            "Authorization: x\r\nInjected: yes",
            "No separator",
        ]:
            with self.subTest(value=value), self.assertRaises(ManagerError):
                parse_headers([value])


class Screen:
    def __init__(self, height, width, keys=()):
        self.height, self.width, self.output = height, width, []
        self.keys = iter(keys)

    def getmaxyx(self):
        return self.height, self.width

    def erase(self):
        pass

    def refresh(self):
        pass

    def addstr(self, y, x, text, *args):
        assert 0 <= y < self.height
        self.output.append(text)

    def get_wch(self):
        return next(self.keys)


class UITests(unittest.TestCase):
    def test_small_screen_scrolling_and_masked_prompt(self):
        screen = Screen(6, 20)
        self.assertFalse(draw_list(screen, "Title", ["row"], 0, "help"))
        screen = Screen(12, 40)
        self.assertTrue(
            draw_list(screen, "Subscriptions", [str(i) for i in range(30)], 29, "help")
        )
        self.assertIn("29", screen.output)
        screen = Screen(12, 40, ["\n"])
        self.assertEqual(
            prompt(screen, "Secret", "private-token", secret=True), "private-token"
        )
        self.assertNotIn("private-token", " ".join(screen.output))


if __name__ == "__main__":
    unittest.main()
