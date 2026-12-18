#!/usr/bin/env python3
"""Subscription setup and validated activation; runtime controls belong in MetaCubeXD."""

import argparse
import copy
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import os
import re
import secrets
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import quote, urlsplit

import requests
import yaml
from parser import SubscriptionParser

UI_KEYS = ("external-ui", "external-ui-name", "external-ui-url")
CONTROLLER_KEYS = (
    "external-controller",
    "external-controller-tls",
    "external-controller-unix",
    "external-controller-pipe",
    "external-controller-cors",
    "secret",
    *UI_KEYS,
)


class ManagerError(Exception):
    pass


def error_message(exc):
    # Requests and YAML exceptions may contain subscription tokens or header values.
    if isinstance(exc, ManagerError):
        return str(exc)
    if isinstance(exc, requests.HTTPError):
        return f"HTTP {exc.response.status_code}"
    if isinstance(exc, requests.Timeout):
        return "Request timed out"
    if isinstance(exc, requests.RequestException):
        return "Connection failed"
    if isinstance(exc, yaml.YAMLError):
        return "Invalid YAML"
    if isinstance(exc, OSError):
        return exc.strerror or "File operation failed"
    return type(exc).__name__


def atomic_write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    name = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as f:
            name = f.name
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)  # Replaces symlinks, never their downloaded targets.
    finally:
        if name and os.path.exists(name):
            os.unlink(name)


def read_profile(text):
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or not (
        data.get("proxies") or data.get("proxy-providers")
    ):
        raise ManagerError(
            "A full Mihomo YAML profile with proxies or providers is required"
        )
    return data


def parse_headers(values):
    headers = requests.structures.CaseInsensitiveDict()
    for value in values:
        name, sep, content = value.partition(":")
        name, content = name.strip(), content.strip()
        if not sep or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise ManagerError("Use Header-Name: value")
        try:
            requests.utils.check_header_validity((name, content))
            name.encode("ascii")
            content.encode("latin-1")
        except (requests.exceptions.InvalidHeader, UnicodeError):
            raise ManagerError("Invalid header name or value") from None
        headers[name] = content
    return dict(headers)


def endpoint(config):
    listener = config.get("external-controller", "")
    if not listener:
        raise ManagerError("Configure the HTTP controller listener first")
    host, sep, port = listener.rpartition(":")
    if not sep or not port.isdigit():
        raise ManagerError("Controller listener must be host:port")
    if host in ("", "0.0.0.0", "[::]"):
        host = "127.0.0.1"
    return f"http://{host}:{port}"


class Controller:
    def __init__(self, config, url=""):
        self.url = (url or endpoint(config)).rstrip("/")
        if urlsplit(self.url).scheme not in ("http", "https"):
            raise ManagerError("Controller URL must use HTTP or HTTPS")
        self.secret = str(config.get("secret", ""))

    def request(self, method, path, **kwargs):
        with requests.Session() as session:
            session.trust_env = (
                False  # Never send local controller credentials to an outbound proxy.
            )
            response = session.request(
                method,
                self.url + path,
                headers={"Authorization": "Bearer " + self.secret},
                timeout=15,
                **kwargs,
            )
            response.raise_for_status()
            return response.json() if response.content else None

    def reload(self, text):
        self.request("PUT", "/configs?force=true", json={"payload": text})

    def selections(self):
        proxies = self.request("GET", "/proxies")["proxies"]
        return {
            name: group["now"]
            for name, group in proxies.items()
            if group.get("type") == "Selector" and group.get("now")
        }

    def restore_selections(self, selections):
        groups = self.request("GET", "/proxies")["proxies"]
        for name, selected in selections.items():
            group = groups.get(name, {})
            if (
                group.get("type") == "Selector"
                and selected in group.get("all", [])
                and selected != group.get("now")
            ):
                self.request(
                    "PUT", "/proxies/" + quote(name, safe=""), json={"name": selected}
                )


class Manager:
    def __init__(self, directory, subs_file=None, headers=None):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / "manager.yaml"
        self.active_path = self.directory / "config.yaml"
        self.cli_headers = headers or {}
        has_profile = self.active_path.exists()
        if self.path.exists():
            needs_save = False
            self.settings = yaml.safe_load(self.path.read_text())
            # Older manager.yaml files did not import dashboard settings.
            overrides = self.settings["overrides"]
            if has_profile and not all(k in overrides for k in UI_KEYS):
                current = yaml.safe_load(self.active_path.read_text()) or {}
                for key in UI_KEYS:
                    if key in current:
                        overrides.setdefault(key, current[key])
        else:
            needs_save = True
            subscriptions = []
            legacy = (
                Path(subs_file) if subs_file else self.directory / "subscriptions.txt"
            )
            if legacy.exists():
                for raw in legacy.read_text().splitlines():
                    if not raw.strip() or raw.lstrip().startswith("#"):
                        continue
                    name, sep, source = raw.partition("|")
                    source = source.strip() if sep else name.strip()
                    # Legacy unnamed URLs are not shown as names, to protect their tokens.
                    name = (
                        name.strip()
                        if sep
                        else f"Subscription {len(subscriptions) + 1}"
                    )
                    subscriptions.append(
                        {"name": name, "source": source, "headers": {}}
                    )
            for sub in subscriptions:
                legacy_cache = self.legacy_cache(sub)
                if legacy_cache.exists():
                    sub["legacy_cache"] = legacy_cache.name
            active = ""
            if self.active_path.is_symlink():
                for sub in subscriptions:
                    if self.legacy_cache(sub).resolve() == self.active_path.resolve():
                        active = sub["name"]
            if has_profile:
                current = yaml.safe_load(self.active_path.read_text()) or {}
                self.settings = {
                    "subscriptions": subscriptions,
                    "headers": {"User-Agent": "mihomo"},
                    "controller_url": "",
                    "overrides": {
                        k: current[k] for k in CONTROLLER_KEYS if k in current
                    },
                    "active": active,
                    "last_apply": "Imported existing configuration",
                }
            else:
                self.settings = self.defaults()
                self.settings["subscriptions"].extend(subscriptions)
        if not has_profile:
            overrides = self.settings["overrides"]
            # Older managers could be created with an empty overrides mapping.
            if "external-controller" not in overrides:
                overrides = {**self.defaults()["overrides"], **overrides}
                self.settings["overrides"] = overrides
                needs_save = True
            if not overrides.get("secret"):
                overrides["secret"] = secrets.token_urlsafe(32)
                needs_save = True
        if needs_save:
            self.save()
        self.status = "Press r to check the controller"

    @staticmethod
    def defaults():
        return yaml.safe_load(Path(__file__).with_name("manager.yaml").read_text())

    def initialize(self):
        """Create the first boot snapshot before the controller is running."""
        if self.active_path.exists():
            return
        overrides = self.settings["overrides"]
        endpoint(overrides)
        # Fail closed until the user activates a subscription. A real node keeps
        # this snapshot compatible with read_profile() and the normal reload path.
        profile = {
            "proxies": [{"name": "No subscription", "type": "reject"}],
            "rules": ["MATCH,REJECT"],
            **overrides,
        }
        text = yaml.safe_dump(profile, allow_unicode=True, sort_keys=False)
        self.validate_text(text, in_container=True)
        atomic_write(self.active_path, text)

    @property
    def subscriptions(self):
        return self.settings["subscriptions"]

    def save(self):
        atomic_write(
            self.path,
            yaml.safe_dump(self.settings, allow_unicode=True, sort_keys=False),
        )

    def legacy_cache(self, sub):
        name = "".join(c if c.isalnum() or c in "-_." else "_" for c in sub["name"])
        return self.directory / (name + ".yaml")

    def cache(self, sub):
        key = hashlib.sha256(sub["source"].encode()).hexdigest()
        return self.directory / "downloads" / (key + ".yaml")

    def cached(self, sub):
        path = self.cache(sub)
        if path.exists() or not sub.get("legacy_cache"):
            return path
        return self.directory / sub["legacy_cache"]

    def edit_subscription(self, index, name, source):
        name, source = name.strip(), source.strip()
        if not name or not source or any(c in name + source for c in "\r\n"):
            raise ManagerError("A name and a single-line source are required")
        if any(
            s["name"] == name for i, s in enumerate(self.subscriptions) if i != index
        ):
            raise ManagerError("Subscription names must be unique")
        if index is None:
            self.subscriptions.append({"name": name, "source": source, "headers": {}})
        else:
            sub = self.subscriptions[index]
            if sub["name"] == self.settings["active"]:
                self.settings["active"] = name
            if sub["source"] != source:
                sub.pop("last_download", None)
                sub.pop("legacy_cache", None)
            sub.update(name=name, source=source)
        self.save()

    def remove(self, index):
        if self.subscriptions[index]["name"] == self.settings["active"]:
            raise ManagerError(
                "Activate another subscription before removing the active entry"
            )
        self.subscriptions.pop(index)
        self.save()

    def node_profile(self, sub, nodes):
        if not nodes:
            raise ManagerError("Subscription contains no supported nodes")
        names = [node["name"] for node in nodes]
        cache = self.cached(sub)
        if cache.exists():
            profile = read_profile(cache.read_text())
            previous = {node["name"] for node in profile.get("proxies", [])}
            for group in profile.get("proxy-groups", []):
                if "proxies" not in group:
                    continue
                references = group["proxies"]
                included_all = bool(previous) and previous.issubset(references)
                references = [
                    name for name in references if name not in previous or name in names
                ]
                if included_all:
                    references += [name for name in names if name not in references]
                group["proxies"] = references
        else:
            profile = {
                "mixed-port": 7890,
                "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": names}],
                "rules": ["MATCH,Proxy"],
            }
        profile["proxies"] = nodes
        return profile

    def local_profile(self, text):
        """Use the same local controller and dashboard settings for validation and apply."""
        profile = read_profile(text)
        for key in CONTROLLER_KEYS:
            profile.pop(key, None)
        profile.update(self.settings["overrides"])
        return profile

    def download(self, sub):
        headers = requests.structures.CaseInsensitiveDict(self.settings["headers"])
        headers.update(sub.get("headers", {}))
        headers.update(self.cli_headers)
        parser = SubscriptionParser(headers=dict(headers))
        try:
            if sub["source"].startswith(("http://", "https://")):
                result = parser.parse(sub["source"])
                profile, nodes = result["clash_config"], result["proxies"]
            else:
                source = Path(sub["source"])
                if not source.is_absolute():
                    source = self.directory / source
                profile, nodes = parser._parse_content(source.read_text())
            if profile is None:
                profile = self.node_profile(sub, nodes)
            text = yaml.safe_dump(profile, allow_unicode=True, sort_keys=False)
            compiled = self.local_profile(text)
            self.validate_text(yaml.safe_dump(compiled, allow_unicode=True))
            atomic_write(self.cache(sub), text)
            sub["last_download"] = "Downloaded " + datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            )
            self.save()
            return (
                f"Downloaded {len(profile.get('proxies', []))} nodes; activate to apply"
            )
        except Exception as exc:
            sub["last_download"] = "Download failed: " + error_message(exc)
            self.save()
            raise

    def controller(self, config=None):
        if config is None:
            config = yaml.safe_load(self.active_path.read_text())
        return Controller(config, self.settings.get("controller_url", ""))

    def refresh_status(self):
        try:
            version = self.controller().request("GET", "/version")["version"]
            self.status = "Controller online: " + version
        except Exception as exc:
            self.status = "Controller unavailable: " + error_message(exc)
        return self.status

    def validate(self, path, *, in_container=False):
        if in_container:
            command = ["/mihomo", "-d", str(self.directory), "-t", "-f", str(path)]
        else:
            command = [
                "docker",
                "exec",
                "meta",
                "/mihomo",
                "-t",
                "-f",
                "/root/.config/mihomo/" + path.name,
            ]
        result = subprocess.run(command, capture_output=True, timeout=45)
        if result.returncode:
            raise ManagerError(
                "Kernel rejected the profile; active configuration unchanged"
            )

    def validate_text(self, text, *, in_container=False):
        path = self.directory / ".candidate.yaml"
        atomic_write(path, text)
        try:
            self.validate(path, in_container=in_container)
        finally:
            path.unlink(missing_ok=True)

    def activate(self, sub=None):
        old_text = self.active_path.read_text()
        candidate = self.local_profile(self.cached(sub).read_text() if sub else old_text)
        old_client = self.controller()
        new_client = self.controller(candidate)
        selections = old_client.selections()
        candidate["mode"] = old_client.request("GET", "/configs")["mode"]
        text = yaml.safe_dump(candidate, allow_unicode=True, sort_keys=False)
        self.validate_text(text)
        # Keep an independent boot snapshot; downloading an active subscription cannot change it.
        atomic_write(self.directory / "last-good.yaml", old_text)
        old_settings = copy.deepcopy(self.settings)
        atomic_write(self.active_path, text)
        try:
            old_client.reload(text)
            new_client.request("GET", "/version")
            new_client.restore_selections(selections)
            if sub:
                self.settings["active"] = sub["name"]
            self.settings["last_apply"] = "Applied " + datetime.now(
                timezone.utc
            ).isoformat(timespec="seconds")
            self.save()
        except Exception as exc:
            atomic_write(self.active_path, old_text)
            self.settings = old_settings
            recovered = False
            # A timed-out reload may have changed the listener or credentials.
            for client in (new_client, old_client):
                try:
                    client.reload(old_text)
                    old_client.request("GET", "/version")
                    old_client.restore_selections(selections)
                    recovered = True
                    break
                except Exception:
                    continue
            suffix = (
                "Previous profile restored"
                if recovered
                else "Disk restored; controller recovery failed"
            )
            raise ManagerError(
                f"Apply failed: {error_message(exc)}. {suffix}"
            ) from None
        return self.refresh_status()


@contextmanager
def manager_lock(directory):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / ".manager.lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ManagerError("Another subscription manager is open") from None
        yield


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--init", action="store_true", help="Prepare the first snapshot inside Compose"
    )
    ap.add_argument("--config-dir", type=Path, default=Path(__file__).parent / "config")
    ap.add_argument(
        "--subs-file",
        type=Path,
        help="Legacy subscription list to import on first setup",
    )
    ap.add_argument(
        "--user-agent", help="Override the subscription User-Agent for this session"
    )
    ap.add_argument("--header", action="append", default=[], metavar="NAME:VALUE")
    ap.add_argument(
        "--status",
        action="store_true",
        help="Print controller and active subscription status",
    )
    ap.add_argument(
        "--reload", action="store_true", help="Validate and reload the active snapshot"
    )
    args = ap.parse_args()
    try:
        headers = parse_headers(args.header)
        if args.user_agent is not None:
            headers = parse_headers(
                [f"{k}: {v}" for k, v in headers.items()]
                + ["User-Agent: " + args.user_agent]
            )
        if args.init and os.geteuid() == 0:
            # Match the bind mount owner so the host TUI can read mode-0600 files.
            owner = args.config_dir.stat()
            os.setgroups([])
            os.setgid(owner.st_gid)
            os.setuid(owner.st_uid)
        with manager_lock(args.config_dir):
            manager = Manager(args.config_dir, args.subs_file, headers)
            if args.init:
                manager.initialize()
            elif args.reload:
                print(manager.activate())
            elif args.status:
                print("Active subscription:", manager.settings["active"] or "none")
                print(manager.refresh_status())
                print(manager.settings.get("last_apply", ""))
            else:
                import curses
                from manager_ui import run

                curses.wrapper(run, manager)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(error_message(exc))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
