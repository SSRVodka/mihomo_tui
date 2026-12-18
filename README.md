# Mihomo TUI

Desktop clients like Clash Party make it easy to update and switch between Mihomo configurations. The standalone MetaCubeXD web UI lacks a convenient way to do this. This TUI brings that workflow to headless servers over SSH.

## Quick start

With Docker Compose, Python 3, PyYAML and Requests installed, run these commands from the repository root.

```sh
docker compose up -d --build
python3 sub_manager.py
```

Press **n** to add a subscription, **u** to download or update it, and **a** to activate it. To switch configurations, select another downloaded subscription and press **a**. Press **?** for help.

## Configuration

On first startup, Compose uses the [default template](manager.yaml) below to create **`config/manager.yaml`**. Edit that private file and keep the generated secret. The TUI manages `subscriptions`, `active` and `last_apply` for you.

```yaml
# Public defaults for new installations. Keep private settings in config/manager.yaml.
subscriptions: []
headers:
  User-Agent: mihomo
controller_url: ""
overrides:
  # Compose generates a unique secret on first setup. Never commit a real one.
  external-controller: "127.0.0.1:9090"
  secret: ""
  external-controller-cors:
    allow-origins:
      - "http://127.0.0.1:4777"
      - "http://localhost:4777"
    allow-private-network: true

  # For LAN access, enable allow-lan and set bind-address to the host's LAN IP.
  allow-lan: false
  bind-address: "127.0.0.1"
  port: 7890
  socks-port: 7891
  redir-port: 7892
  mixed-port: 7893

  # Compose serves MetaCubeXD separately on 4777. To also serve /ui/ on
  # the controller, change external-ui to /external-ui and set the options below.
  external-ui: ""
  # external-ui-name: xd
  # external-ui-url: https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip
active: ""
last_apply: "Waiting for the first subscription"
```

### Local overrides

Settings under `overrides` apply across subscriptions. For example, to enable LAN access, update these keys inside the existing `overrides` section using your server’s address and trusted network.

```yaml
  allow-lan: true
  bind-address: "192.168.1.10"
  lan-allowed-ips: ["192.168.1.0/24"]
```

Each override replaces the entire top-level value, including lists and nested sections such as `dns`. The manager keeps the current proxy `mode` when switching or reloading profiles.

Close the TUI before editing the file. After saving, run `python3 sub_manager.py --reload` or reopen the TUI and press **R**.
