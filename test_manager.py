import copy
import base64
import io
from contextlib import redirect_stderr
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
from manager_ui import cells, draw_list, fit, prompt, subscriptions_view
from parser import SubscriptionParser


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
LOCAL_UI = {
    "external-ui": "/external-ui",
    "external-ui-name": "xd",
    "external-ui-url": "https://example.org/dashboard.zip",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, data):
        body = data.encode() if isinstance(data, str) else json.dumps(data).encode()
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


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def test_template_bootstrap_and_repeat_start(self):
        manager = Manager(self.directory)
        overrides = manager.settings["overrides"]
        self.assertFalse(overrides["allow-lan"])
        self.assertEqual(overrides["external-controller"], "127.0.0.1:9090")
        self.assertTrue(overrides["secret"])
        other = Manager(self.directory / "other")
        self.assertNotEqual(overrides["secret"], other.settings["overrides"]["secret"])
        with patch("sub_manager.subprocess.run") as kernel:
            kernel.return_value.returncode = 0
            manager.initialize()
            self.assertEqual(kernel.call_args.args[0][0], "/mihomo")
            profile = yaml.safe_load(manager.active_path.read_text())
            self.assertEqual(profile["rules"], ["MATCH,REJECT"])
            for key, value in overrides.items():
                self.assertEqual(profile[key], value)
            self.assertEqual(
                manager.local_profile(manager.active_path.read_text()), profile
            )
            before = [p.read_bytes() for p in (manager.path, manager.active_path)]
            Manager(self.directory).initialize()
            kernel.assert_called_once()
            self.assertEqual(
                before, [p.read_bytes() for p in (manager.path, manager.active_path)]
            )
            for path in (manager.path, manager.active_path):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_custom_manager_without_snapshot(self):
        template = Path(__file__).with_name("manager.yaml")
        settings = yaml.safe_load(template.read_text())
        settings["overrides"].update(
            {"allow-lan": True, "bind-address": "192.0.2.1", **LOCAL_UI}
        )
        atomic_write(self.directory / "manager.yaml", yaml.safe_dump(settings))
        manager = Manager(self.directory)
        with patch.object(manager, "validate"):
            manager.initialize()
        active = yaml.safe_load(manager.active_path.read_text())
        self.assertTrue(active["secret"])
        for key, value in manager.settings["overrides"].items():
            self.assertEqual(active[key], value)

    def test_rejected_bootstrap_leaves_no_snapshot(self):
        manager = Manager(self.directory)
        with patch("sub_manager.subprocess.run") as kernel:
            kernel.return_value.returncode = 1
            with self.assertRaises(ManagerError):
                manager.initialize()
        self.assertFalse(manager.active_path.exists())
        self.assertFalse((self.directory / ".candidate.yaml").exists())

    def test_older_manager_without_listener_uses_template(self):
        settings = Manager.defaults()
        settings["overrides"] = {"mixed-port": 8888}
        atomic_write(self.directory / "manager.yaml", yaml.safe_dump(settings))
        manager = Manager(self.directory)
        with patch.object(manager, "validate"):
            manager.initialize()
        active = yaml.safe_load(manager.active_path.read_text())
        self.assertEqual(active["external-controller"], "127.0.0.1:9090")
        self.assertEqual(active["mixed-port"], 8888)

    def test_existing_profile_is_preserved(self):
        path = self.directory / "config.yaml"
        original = yaml.safe_dump({**PROFILE, **LOCAL_UI, "mixed-port": 8111})
        atomic_write(path, original)
        manager = Manager(self.directory)
        manager.initialize()
        self.assertEqual(path.read_text(), original)
        self.assertEqual(manager.settings["overrides"], LOCAL_UI)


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

    def test_first_import_keeps_ui_when_subscription_omits_it(self):
        directory = self.directory / "first"
        active = {**yaml.safe_load(self.original), **LOCAL_UI}
        atomic_write(directory / "config.yaml", yaml.safe_dump(active))
        manager = Manager(directory)
        sub = {"name": "New", "source": "new.yaml"}
        atomic_write(manager.cache(sub), yaml.safe_dump(PROFILE))
        with patch.object(manager, "validate"):
            manager.activate(sub)
        saved = Manager(directory).settings["overrides"]
        for key, value in LOCAL_UI.items():
            self.assertEqual(saved.get(key), value)
            self.assertEqual(self.server.applied.get(key), value)

    def test_existing_manager_preserves_ui_and_explicit_overrides(self):
        active = {**yaml.safe_load(self.original), **LOCAL_UI}
        atomic_write(self.manager.active_path, yaml.safe_dump(active))
        self.manager.settings["overrides"]["external-ui-name"] = "custom"
        self.manager.save()
        manager = Manager(self.directory)
        sub = manager.subscriptions[0]
        incoming = {**PROFILE, **dict.fromkeys(LOCAL_UI, "provider")}
        self.server.profile = yaml.safe_dump(incoming)
        expected = {**LOCAL_UI, "external-ui-name": "custom"}
        validated = []
        with patch.object(manager, "validate_text", side_effect=validated.append):
            manager.download(sub)
            self.assertEqual(yaml.safe_load(manager.cache(sub).read_text()), incoming)
            manager.activate(sub)
            manager.activate()
        self.assertEqual(len(validated), 3)
        profiles = [yaml.safe_load(text) for text in validated]
        profiles.append(self.server.applied)
        profiles.append(yaml.safe_load(manager.active_path.read_text()))
        for profile in profiles:
            for key, value in expected.items():
                self.assertEqual(profile.get(key), value)

    def test_subscription_cannot_enable_an_unconfigured_ui(self):
        sub = self.manager.subscriptions[0]
        atomic_write(self.manager.cache(sub), yaml.safe_dump({**PROFILE, **LOCAL_UI}))
        self.manager.activate(sub)
        for key in LOCAL_UI:
            self.assertNotIn(key, self.server.applied)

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

    def test_anytls_response_download_and_activation(self):
        sub = self.manager.subscriptions[0]
        sub["headers"] = {"User-Agent": "mihomo/1.19.34"}
        uri = (
            "anytls://fixture-password@example.org:443?insecure=0&sni=example.org#Node"
        )
        self.server.profile = base64.b64encode(uri.encode()).decode()
        self.manager.download(sub)
        cached = yaml.safe_load(self.manager.cache(sub).read_text())
        self.assertEqual(cached["proxies"][0]["type"], "anytls")
        self.assertEqual(cached["proxy-groups"], PROFILE["proxy-groups"])
        self.assertEqual(cached["rules"], PROFILE["rules"])
        self.assertEqual(self.server.headers["User-Agent"], "mihomo/1.19.34")
        self.manager.activate(sub)
        self.assertEqual(self.server.applied["proxies"][0]["type"], "anytls")
        self.assertEqual(self.server.selection, "Node")
        before = self.manager.cache(sub).read_bytes()
        self.server.profile = uri + "\nanytls://private-secret@host:invalid#Broken"
        with self.assertRaisesRegex(ValueError, "Invalid subscription node"):
            self.manager.download(sub)
        self.assertEqual(self.manager.cache(sub).read_bytes(), before)
        self.assertEqual(self.server.applied["proxies"][0]["type"], "anytls")

    def test_node_list_reconciles_groups_and_creates_new_profile(self):
        sub = self.manager.subscriptions[0]
        nodes = [{**PROFILE["proxies"][0], "name": "Replacement"}]
        profile = self.manager.node_profile(sub, nodes)
        self.assertEqual(
            profile["proxy-groups"][0]["proxies"], ["DIRECT", "Replacement"]
        )
        self.assertEqual(profile["rules"], PROFILE["rules"])
        self.manager.edit_subscription(None, "New", "https://example.org/new")
        fresh = self.manager.node_profile(self.manager.subscriptions[-1], nodes)
        self.assertEqual(fresh["proxy-groups"][0]["proxies"], ["Replacement"])
        self.assertEqual(fresh["rules"], ["MATCH,Proxy"])
        self.assertEqual(fresh["mixed-port"], 7890)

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


class ParserTests(unittest.TestCase):
    def test_plain_and_encoded_anytls_preserve_tls_fields(self):
        raw = "anytls://p%40ss%3Aword@[2001:db8::1]:8443?insecure=1&sni=tls.example&fp=firefox&alpn=h2%2Chttp%2F1.1#%E6%B5%8B%E8%AF%95"
        for content in (raw, base64.b64encode(raw.encode()).decode()):
            with self.subTest(encoded=content != raw):
                profile, nodes = SubscriptionParser()._parse_content(content)
                self.assertIsNone(profile)
                self.assertEqual(
                    nodes,
                    [
                        {
                            "name": "测试",
                            "type": "anytls",
                            "server": "2001:db8::1",
                            "port": 8443,
                            "password": "p@ss:word",
                            "udp": True,
                            "client-fingerprint": "firefox",
                            "sni": "tls.example",
                            "skip-cert-verify": True,
                            "alpn": ["h2", "http/1.1"],
                        }
                    ],
                )
        _, nodes = SubscriptionParser()._parse_content(
            "anytls://test@example.org:443?insecure=0#Secure"
        )
        self.assertFalse(nodes[0].get("skip-cert-verify", False))
        self.assertEqual(nodes[0]["client-fingerprint"], "chrome")

    def test_invalid_subscriptions_fail_without_leaking_credentials(self):
        for raw in (
            "",
            "anytls://private-secret@host:invalid",
            "unknown://private-secret@host:443",
        ):
            output = io.StringIO()
            with redirect_stderr(output), self.assertRaises(ValueError) as caught:
                SubscriptionParser()._parse_content(raw)
            self.assertNotIn(
                "private-secret", str(caught.exception) + output.getvalue()
            )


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
        assert 0 <= x and x + sum(map(cells, text)) < self.width
        self.output.append(text)

    def get_wch(self):
        return next(self.keys)


class UITests(unittest.TestCase):
    def test_subscription_layout_on_narrow_and_wide_screens(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = Manager(directory)
            manager.status = "Controller online: v1.2"
            manager.edit_subscription(None, "Main", "private-source")
            manager.edit_subscription(None, "测试" * 24, "second-source")
            manager.settings["active"] = "Main"
            atomic_write(manager.cache(manager.subscriptions[0]), "fixture")
            for height, width in ((9, 35), (18, 80), (30, 140)):
                with self.subTest(width=width):
                    screen = Screen(height, width)
                    self.assertTrue(subscriptions_view(screen, manager, 1, ""))
                    self.assertIn("Active · Cached", screen.output)
                    self.assertIn("No cache", screen.output)
                    self.assertIn("Quit", screen.output)
                    self.assertNotIn("private-source", " ".join(screen.output))

    def test_empty_list_and_offline_controller(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = Manager(directory)
            manager.status = "Controller unavailable: HTTP 401"
            screen = Screen(9, 35)
            subscriptions_view(screen, manager, 0, "")
            self.assertIn("No subscriptions yet", screen.output)
            self.assertIn(manager.status, screen.output)
            self.assertIn("New", screen.output)

    def test_input_clipping_and_masking(self):
        self.assertEqual(fit("测试abc", 5), "测试…")
        self.assertEqual(fit("测试abc", 5, tail=True), "试abc")
        screen = Screen(9, 35, ["p", "w", "\n"])
        self.assertEqual(prompt(screen, "Secret", secret=True), "pw")
        self.assertIn("**", screen.output)
        self.assertNotIn("pw", " ".join(screen.output))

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
