[English](README.md) | [简体中文](README_ZH.md) | [日本語](README_JA.md)

# LanPilot Switch v1.0.0

Control one or more authorized Windows **Target PCs** (Agent) from the AI client or CLI on your **Controller PC** (Client). The foreground Agent accepts requests only while its window is open; clicking **X** or **Stop and exit** closes sockets and terminates managed jobs. No persistent service or startup task is installed.

This first release uses pinned TLS 1.3 with a unique leaf certificate per installation. A bearer token grants command, file and desktop access with the Target PC user’s rights. Use trusted devices, review tool calls and never expose the Target PC to the internet. See [SECURITY.md](SECURITY.md).

> **Anti-cheat notice:** This personal open-source build has no commercial code-signing certificate and includes remote input (`SendInput`), screen capture, and process inspection. **Fully close `LanPilot-Agent.exe` on the Target PC before launching online or multiplayer games with anti-cheat** (such as ACE, EAC, BattlEye, Vanguard, or GameGuard), and never use remote input or automation against online games. Because no background service is installed, closing the window exits cleanly.

**Use your preferred model and sign-in method.** Any client with standard MCP tool support can use a subscription login, your own OpenAI, Anthropic or DeepSeek API key, a third-party API relay, or local models in Ollama or LM Studio. You can also use the CLI directly. Model credentials stay with your client; pairing with the Target PC is still required.

## Windows x64 · install once per PC

**1. Download first.** From the trusted repository’s **v1.0.0** GitHub Release, save `install_lanpilot.ps1` and `install_lanpilot.cmd` in a new private folder. This personal open-source release has no commercial code-signing certificate. Windows SmartScreen may show an unknown publisher. Keep Windows protection enabled.

**2. Check the files before running.** We recommend comparing the SHA-256 of each script and ZIP with a trusted `SHA256SUMS.txt`. You can also use [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) to verify the build provenance of each file, including the manifest, and check the release workflow and source commit for `v1.0.0`. Example for the PowerShell script:

```powershell
Get-FileHash .\install_lanpilot.ps1 -Algorithm SHA256
gh attestation verify .\install_lanpilot.ps1 --repo Morning-pfs/LanPilot-Switch-MCP
```

**3. Run locally.** Stop if verification fails. Double-click `install_lanpilot.cmd` and select **1 · Target PC (Agent)** or **2 · Controller PC (Client)**. For online installation keep the manifest outside the installer folder. For offline use place `SHA256SUMS.txt` and the matching `LanPilot-Switch-Agent-Win64.zip` (Target PC) or `LanPilot-Switch-Client-Win64.zip` (Controller PC) beside the scripts. The release installer checks both the manifest and its embedded ZIP digest. You can also extract either verified ZIP to a private folder and keep `_internal` beside the programs.

For offline automation use `.\install_lanpilot.ps1 -Role client -LocalDist . -NoLaunch`. Roles are `agent` (Target PC) and `client` (Controller PC). Use `-InstallDir` for a fresh destination. By default files go into `%LOCALAPPDATA%\LanPilot Switch\Agent` or `Client`. The installer creates a desktop shortcut and opens the chosen app. It refuses existing targets and shortcuts.

## Pair and connect

1. Open `LanPilot-Agent.exe` on the **Target PC** as a standard user. Check the LAN IP. Narrow `allow_cidrs` to the Controller PC’s LAN IPv4 with `/32` and restart. If needed, allow the packaged Agent on Private networks. One UAC prompt covers the local firewall action for TCP 18765 and discovery UDP 18766 on the local subnet. Decline broad Windows prompts.
2. Select **Pair new PC (60 s)** on the **Target PC**. In `LanPilot-Setup.exe` on the **Controller PC**, confirm a trusted Private LAN before scanning, or enter the Target PC’s IP and port. Nothing broadcasts at startup. With double NAT, type the address or switch to the same subnet or AP mode. The first six-digit pairing requires a directly connected physical LAN. Verify the request on the Target PC locally. One success or three failed verifications close the window.
3. Close AI apps on the Controller PC. Give each Target PC a unique, non-sensitive alias. Enter the six digits including leading zeros. Choose **Verify & save** or review selected apps and choose **Pair & connect**. Setup checks the pin and authenticates before committing. Certificate replacement requires local confirmation. Restart apps after integration. Leave the code blank to reconnect with the original pin. Treat manual pairing JSON as a secret and clear clipboard history.
4. To uninstall, remove the selected MCP entries on the **Controller PC**. On the **Target PC**, disable the tunnel and remove the separate LAN rules from the original Agent location and port. Verify cleanup before moving the files. Exit both ends, protect your settings, backups and transfers, then remove the binaries, support files and matching shortcuts. Use a fresh directory for a new installation.

**Discovery.** The Target PC advertises `LanPilot` or your explicit `discovery_name` alias. Check the IP on the Target PC window. By default it listens on eligible physical private IPv4 adapters and loopback. To select a single local IPv4 address, set `host` in the Target PC's settings and restart. Restart after switching networks. If discovery is unavailable, type the IP and port.

**Who has access.** Authorized remote commands, keyboard and mouse input act with the current Windows user’s rights on the Target PC. There is no sandbox. Single-user NTFS ACLs restrict other accounts. Windows CurrentUser DPAPI protects the saved tokens on both the Controller PC and Target PC if someone copies the configuration alone. It cannot stop malware running as that same user. The Target PC migrates a valid legacy token at startup without a plaintext backup. Keep older copies and manual exports private.

### Local settings (Controller PC)

| Client | Detected file |
| --- | --- |
| Antigravity | `~/.gemini/config/mcp_config.json` |
| Claude Desktop | `%APPDATA%\Claude\claude_desktop_config.json` |
| Codex | `~/.codex/config.toml` |
| Cursor | `~/.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |

Codex uses `mcp_servers.lanpilot` in TOML (`CODEX_HOME` is honored). JSON clients use `mcpServers.lanpilot`. Strict UTF-8 JSON is required. The wizard rejects comments, duplicate keys, invalid structures and foreign entries with the same name. Changes reformat JSON and restrict file access to the current user. The exact original bytes are backed up first. **Copy MCP JSON** provides the launcher for this machine, with absolute paths and no token.

### Read-only mode on Target PC and Codex approvals on Controller PC

**The Target PC controls access.** Toggle **Read-only** at the top of the Target PC’s panel. Only the Target PC can change it. It defaults to off and persists in the Target PC’s `config.json`. Enabling it revokes outstanding write permits and blocks commands, process termination, file and clipboard changes, input and window actions with HTTP 403. Completed changes remain. Files, downloads, clipboard text, screenshots and diagnostics are still accessible. GPU queries that launch external programs are skipped. Use emergency stop to block these reads too.

**The Controller PC controls confirmation requests.** Close Codex, select it in Setup, choose the approval mode, apply the integration and restart Codex. Setup writes `default_tools_approval_mode` only under `[mcp_servers.lanpilot]` and removes the whole entry when disconnected from Codex. Other clients and copied JSON omit this field.

- `writes` (recommended default) uses `ToolAnnotations` to skip prompts for 12 read-only tools. It requests confirmation for the other 18 tools, including 7 destructive and 11 other interactive or side-effecting tools. This covers downloads, clipboard, screenshots and crash reports, even without `out`. Screenshots and crash reports can optionally save a new image in the Controller PC’s transfer folder via `out`. The extension (`.png`, `.jpg` or `.jpeg`) selects the encoding. An explicit format must match. Crash reports require `screenshot=true` to use `out`.
- `approve` allows all tools without prompts. Use only for trusted unattended workflows. The Target PC’s read-only mode and emergency stop remain effective.
- `auto` uses Codex policy. Prompts on every call are not guaranteed. For mandatory confirmation, check client policy and the separate `prompt` option in [Codex MCP settings](https://developers.openai.com/codex/mcp/).

**Windows Codex sandbox.** Some clients, including OpenAI Codex CLI in certain Windows configurations, start a restricted shell under a separate account such as `CodexSandboxOnline`. Use the MCP server (`lanpilot-mcp.exe`) registered by `LanPilot-Setup.exe` from your regular user session. A direct CLI call inside that shell can be denied access to the single-user NTFS ACL on `config.json`. Keep that ACL intact. Setup retains the five newest private LanPilot backups per edited client file.

Portable settings default to `config.json` beside each EXE. Source installations use `%LOCALAPPDATA%\LanPilot Switch\client` (Controller) and `agent` (Target). Use `--config` or `LANPILOT_CONFIG` to select a different file. Never share the same settings file between roles. `LANPILOT_HOST` is ignored. `LANPILOT_CLIENT` is a self-reported audit label. Only an independent configuration without saved hosts can use `LANPILOT_URL` and a separate `LANPILOT_TOKEN` together. Never put a token in an MCP entry.

Choose English, 简体中文, 日本語 or 繁體中文 from either window. The saved `language` takes precedence over `LANPILOT_LANG`, then the Windows locale and finally English. Tool names and JSON fields remain stable.

## One controller, multiple devices

Use **New device** on the Controller PC for each additional Target PC. The list shows its saved LAN IP, tunnel availability, connection state and read-only flag. Only the open window polls. The Target PC highlights the peer IP and sanitized self-reported label during a request and for 15 seconds after success, then shows the last controller and elapsed time until token rotation or restart. The label does not verify identity. Authenticated `/v1/status` works while paused, includes `read_only`, omits the controller label and IP, and never extends activity. A successful read such as `/v1/info` counts as activity. Health and status checks do not.

Call `remote_list_hosts` to get the alias, stable `host_id`, GUI default flag, status and tunnel flag. One saved Target PC permits an omitted host. With two or more, always pass the alias or ID as `host`, even when the others are offline. For example, use `remote_info(host="lab")` or `lanpilot.exe --host lab status`. The GUI default grants no authority. Each token is migrated atomically to CurrentUser DPAPI with no plaintext backup. Unpairing on the Controller PC deletes only the local profile; rotate the token on the Target PC to revoke other copies.

## Optional encrypted overlay · off at startup

1. Pair on the LAN first. For this setup we prefer Tailscale with a minimal ACL, then ZeroTier with private membership approval, then self-managed WireGuard. Avoid weak-password public EasyTier relays. Limit the tunnel to Controller PC → Target PC on the configured TCP port. Use non-overlapping private or CGN tunnel addresses.
2. On the **Controller PC**, copy the detected tunnel IPv4. On the **Target PC**, use the standard-user portable Agent, select the matching virtual adapter and paste the Controller PC’s single IPv4. Check the exact InterfaceAlias, local IP and peer before approving UAC. The separate rule restricts the program and TCP port to this interface and peer `/32` with edge traversal blocked. No discovery UDP or pairing on the tunnel.
3. On the **Controller PC**, select the paired device and verify and bind the Target PC’s tunnel IPv4. Both addresses share one 43-character token and the same pinned TLS 1.3 leaf. Switching uses short probes before dispatch. Writes are never retried automatically. Check the result on the Target PC if the response is lost.
4. The Target PC pauses after 15 minutes waiting for first use or idle after tunnel use. Resume locally. Disabling the tunnel closes the listener before firewall cleanup. If UAC is cancelled or the app crashes, retry cleanup in the original Agent before moving it.

## Daily use

Press **Ctrl+Alt+F12** on the **Target PC** for an immediate emergency stop. It blocks all business operations, including reads. Health and authenticated status remain available. The **Ctrl+Alt+F11** fallback also only pauses. Pressing either shortcut again cannot resume control. If neither registers, the Target PC starts paused. Click **Resume control** on the Target PC’s local panel to resume. Revoked requests stay cancelled.

```powershell
.\lanpilot.exe --host lab status
.\lanpilot.exe health
.\lanpilot.exe info
.\lanpilot.exe exec "Write-Output 'Hello from Target PC'"
.\lanpilot.exe fs push .\notes.txt 'C:\Transfer\notes.txt'
.\lanpilot.exe fs pull 'C:\Transfer\notes.txt' .\received.txt
.\lanpilot.exe gui screen --monitor 1 --out .\screen.png
```

### 30 MCP tools

- `remote_list_hosts`, `remote_health`, `remote_info`, `remote_exec`
- `remote_fs_list`, `remote_fs_stat`, `remote_fs_read`, `remote_fs_write`, `remote_fs_edit`, `remote_fs_search`, `remote_fs_mkdir`, `remote_fs_move`, `remote_fs_delete`, `remote_fs_upload`, `remote_fs_download`
- `remote_sys_overview`, `remote_sys_processes`, `remote_sys_kill_process`, `remote_sys_eventlog`, `remote_diag_crash`
- `remote_gui_windows`, `remote_gui_screenshot`, `remote_gui_ui_tree`, `remote_gui_window_action`, `remote_gui_mouse`, `remote_gui_keyboard`, `remote_gui_type_text`, `remote_gui_clipboard`, `remote_gui_click_element`, `remote_gui_sequence`

| CLI group | Commands for individual devices |
| --- | --- |
| Top level | `status`, `health`, `info`, `exec` |
| `fs` | `list stat read write edit search mkdir move delete push pull` |
| `sys` | `overview ps kill eventlog diag-crash` |
| `gui` | `windows screen ui-tree window mouse key type clipboard click-element sequence` |

Use `--help` on each subcommand. `--data @file.json` reads extra arguments. Screenshots use physical pixels and include scaling metadata for multi-monitor layouts, including negative coordinates. File push and pull use bounded chunks, disk headroom and SHA-256 checks. Avoid changing files in transit.

**Files on the Controller PC.** MCP may read supported data files directly inside `LanPilot-Transfers\<host_id>\` next to the Controller PC's pairing JSON. Only place files there that the AI may send to the Target PC. Pass a filename such as `report.pdf` or `capture.png`. Downloads and screenshots require new names. The terminal CLI accepts explicit local paths. Remove MCP registration before moving the Controller PC installation or changing the settings path. Delete old private backups when no longer needed.

The Target PC's file tools protect Windows and Program Files trees. Authorized shell commands retain the user's rights. Uploads require a length and SHA-256. The default per-upload limit is 1 GiB. See [file access and limits](SECURITY.md#file-access-on-both-computers) for supported suffixes and settings.

| Symptom | Check |
| --- | --- |
| No connection | Keep the Target PC panel open. Verify URL, port, route, trusted Private profile, firewall scope and CIDR list. |
| 401 / 403 / 423 | Pair again / check source IP and permissions / resume on the Target PC. Health alone does not authenticate. |
| No UI tree or image | Use an unlocked interactive desktop and a visible, non-minimized window. |
| Invalid configuration | Close editors, check strict JSON and inspect the backup before retrying. |

## Developer setup

Use Windows x64 with CPython 3.12 and Tcl/Tk. From the repository root in PowerShell, run `.\scripts\install_client.ps1 -LaunchSetup`. It detects uv or Python and installs the Controller client in `.venv`. Omit the switch for terminal use. For both roles and local development use the following commands:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[agent,dev]"
.\.venv\Scripts\lanpilot-setup.exe
```

On the Target PC run `.\.venv\Scripts\lanpilot-agent.exe`. Firewall management is reserved for the packaged Agent. For the locked test and release flow see [CONTRIBUTING.md](CONTRIBUTING.md). The project is [MIT licensed](LICENSE). Portable bundles include third-party notices.
