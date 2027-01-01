[English](README.md) | [简体中文](README_ZH.md) | [日本語](README_JA.md)

# LanPilot Switch v1.0.0

用 **控制机**（运行 AI 客户端或命令行的电脑）远程管理一台或多台已授权的 Windows **被控机**。被控机上的前台控制面板打开时监听，点击 **X** 或 **彻底关闭** 会立即释放端口并结束受管任务，无需安装常驻服务或开机自启任务。

正式首发使用 TLS 1.3 和每次安装独立的叶证书钉扎。密钥授予被控机当前 Windows 账户的命令、文件和桌面权限。请逐次审核敏感操作，切勿映射到公网。详见[安全说明](SECURITY.md)。

> **游戏与反作弊提醒：** 本软件为个人开源打包程序，不含商业代码签名，且具备远程键鼠输入（`SendInput`）、截屏与进程读取能力。在启动带反作弊的网游或联机游戏（如 ACE、EAC、BattlEye、Vanguard、GameGuard 等）前，请先**彻底关闭被控机上的 `LanPilot-Agent.exe`**，切勿在网游运行期间进行远程操控或自动化操作，以免触发反作弊拦截或封号风险。本软件无后台常驻服务，关闭窗口即彻底退出。

**模型和登录方式不限。** 无论使用官方订阅登录、自备 OpenAI、Anthropic 或 DeepSeek 等 API Key、第三方中转 API，还是 Ollama、LM Studio 等本地模型，都可通过支持标准 MCP 工具调用的客户端使用 LanPilot，也可直接使用 CLI。模型凭据由客户端自行管理，连接被控机仍需配对。

## Windows x64 安装

**1. 先下载。** 从可信仓库的 GitHub Release **v1.0.0** 下载 `install_lanpilot.ps1` 和 `install_lanpilot.cmd`，存入新的私人目录。个人开源发行包暂未附加商业代码签名证书，Windows SmartScreen 可能提示发布者未知，请保持系统防护开启。

**2. 运行前核验。** 建议对照可信的 `SHA256SUMS.txt`，逐一核对脚本与 ZIP 的 SHA-256。也可使用 [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) 逐个验证文件和清单的构建来源证明，确认发布工作流及源码提交与 `v1.0.0` 一致。以下命令以 PowerShell 脚本为例：

```powershell
Get-FileHash .\install_lanpilot.ps1 -Algorithm SHA256
gh attestation verify .\install_lanpilot.ps1 --repo Morning-pfs/LanPilot-Switch-MCP
```

**3. 在本地运行。** 核验失败请停止。双击 `install_lanpilot.cmd`，选择 **1 被控端（Agent）** 或 **2 控制端（Client，AI 所在电脑）**。在线安装时请将校验清单另存到脚本目录之外；离线安装时将 `SHA256SUMS.txt` 和对应的 `LanPilot-Switch-Agent-Win64.zip`（被控机）或 `LanPilot-Switch-Client-Win64.zip`（控制机）放到脚本旁。发布版安装器会按清单和内置摘要双重校验 ZIP。也可将已核验的 ZIP 解压到独立的私人目录，保留 EXE 旁的 `_internal`。

自动化示例为 `.\install_lanpilot.ps1 -Role client -LocalDist . -NoLaunch`。`-Role` 支持 `agent`（被控端）和 `client`（控制端）。`-InstallDir` 可指定全新目录。默认安装至 `%LOCALAPPDATA%\LanPilot Switch\Agent` 或 `Client`，创建桌面快捷方式并启动。已有目录和快捷方式不会被覆盖。

## 配对与接入

1. 在**被控机**以普通用户打开 `LanPilot-Agent.exe`，核对局域网地址，建议将 `allow_cidrs` 缩小至控制机局域网 IPv4 的 `/32` 后重启。需要放行时在绿色版点「放行专用网络防火墙」。单次 UAC 仅用于本次规则操作，限定当前程序、Private、LocalSubnet、TCP 18765 和发现 UDP 18766，拒绝宽泛放行。
2. 在**被控机**点击 **配对新电脑（60 秒）**。在**控制机**打开 `LanPilot-Setup.exe`，确认可信专用网络后主动扫描，或直接输入被控机的 IP 和端口。启动时不广播。双层路由请手填 IP 或改为同网段 / AP 模式。首次 6 位码配对必须在物理直连局域网完成。请在被控机核实对象，成功一次或验证失败三次即自动关闭配对窗口。
3. 关闭控制机上的 AI 客户端。为被控机填写唯一且不敏感的别名，输入含前导零的 6 位配对码，点 **验证并保存** 或核对勾选项后点 **一键配对并接入所选 AI**。向导先校验证书和授权再写入，更换证书需明确确认重新配对，接入后重启 AI 客户端。留空配对码可复用原证书。手动导入的配对 JSON 含完整密钥，请通过安全渠道传递并清理剪贴板历史。
4. 卸载前先在**控制机**的向导中移除所选 MCP。在**被控机**原路径、原端口关闭异地并清理，再移除局域网规则。确认规则已清理后退出两端程序，妥善保管设置、备份及传输文件，只删除本次安装的程序、支持文件和对应快捷方式。再次安装请使用新目录。

**发现与网卡**　被控机默认广播名称为 `LanPilot`，也可在被控机设置中显式填写 `discovery_name` 别名，请核对被控机窗口中的 IP。默认监听符合条件的物理网卡私有 IPv4 和回环地址；可将 `host` 设为指定的本机 IPv4，修改配置或切换网络后请重启。无法自动发现时可直接填写 IP 和端口。

**权限与密钥。** 已授权的远程命令和键鼠操作等同于使用被控机当前 Windows 用户的权限，程序不提供沙箱。单用户 NTFS ACL 限制其他账户访问。控制机与被控机两端保存的令牌均由 Windows CurrentUser DPAPI 加密，单独拷走配置备份也难以离线读取令牌，但这些措施无法防范同一用户身份下运行的恶意软件。被控机启动时会自动迁移有效的旧令牌，不生成明文备份。请妥善保管历史副本和手动导出的配对信息。

### AI 客户端配置位置（控制机）

| 客户端 | 默认探测路径 |
| --- | --- |
| Antigravity | `~/.gemini/config/mcp_config.json` |
| Claude Desktop | `%APPDATA%\Claude\claude_desktop_config.json` |
| Codex | `~/.codex/config.toml` |
| Cursor | `~/.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |

Codex 使用 TOML 的 `mcp_servers.lanpilot`，支持 `CODEX_HOME`。JSON 客户端使用 `mcpServers.lanpilot`。仅接受严格的 UTF-8 JSON，拒绝注释、重复键、异常结构和同名未知条目。写入前按原始字节备份，写入会重排格式并将文件权限收窄到当前用户。「复制 MCP JSON」包含控制机本机绝对路径，不含密钥。

### 被控机只读模式和控制机 Codex 审批

**被控机决定允许做什么。** 在被控机面板顶部点「只读模式」切换，仅本机可改，默认关闭，保存在被控机的 `config.json`。开启后会撤销已有写操作许可，阻止执行命令、结束进程、写入文件或剪贴板、键鼠及窗口操作，返回 HTTP 403。已完成的操作无法撤回。仍可查看文件、下载、读取剪贴板、截屏和诊断（诊断跳过需要外部程序的 GPU 查询）。要连同业务读取一起阻断，请使用急停暂停。

**控制机决定何时请求确认。** 关闭 Codex，在接入区勾选 Codex，选择审批模式并点击「一键配对并接入所选 AI」，然后重启 Codex。向导只在 `[mcp_servers.lanpilot]` 写入 `default_tools_approval_mode`，移除接入时一并清理；其他客户端的 JSON 和复制的 JSON 不含此字段。

- `writes`（推荐默认）按 `ToolAnnotations` 对 12 个只读工具免审批，对其余 18 个工具请求确认，其中 7 个标为破坏性，11 个涉及其他副作用或交互。下载、剪贴板、截图和崩溃诊断均请求确认。截图和崩溃诊断即使不传 `out` 也适用，传入时可在控制机的传输目录新建图片。文件扩展名（`.png`、`.jpg` 或 `.jpeg`）决定编码，显式指定的格式须与之匹配；崩溃诊断使用 `out` 时须开启 `screenshot=true`。
- `approve` 允许全部工具免审批，仅用于可信的非交互工作台。被控机的只读或暂停限制仍然生效。
- `auto` 使用 Codex 的审批策略，不能保证逐次弹窗。需要每次确认时请核对客户端策略与 [Codex MCP 配置](https://developers.openai.com/codex/mcp/)中单独的 `prompt` 选项。

**Windows 版 Codex 沙箱**　在 OpenAI Codex CLI 等客户端中，如果受限 Shell 使用 `CodexSandboxOnline` 等独立低权限账户，请使用 `LanPilot-Setup.exe` 在正常登录账户下注册的 **MCP 模式（`lanpilot-mcp.exe`）**。不要在沙箱 Shell 中直接调用 CLI 读取 `config.json`，单用户 NTFS ACL 会拒绝访问，请保留这项保护。向导为每个被修改的客户端文件保留最近 5 份私有备份。

绿色版各自使用程序旁的 `config.json`；源码版默认在 `%LOCALAPPDATA%\LanPilot Switch` 下按 `client`（控制端）和 `agent`（被控端）分目录。可用 `--config` 或 `LANPILOT_CONFIG` 指定路径，控制端与被控端不要共用文件。忽略 `LANPILOT_HOST`，`LANPILOT_CLIENT` 只用作自报审计标签。独立外部服务须使用无主机档案的单独配置，同时提供 `LANPILOT_URL` 和专用的 `LANPILOT_TOKEN`，不要把密钥写入 MCP 配置。

两端窗口均可热切换 English、简体中文、日本語、繁體中文，依次读取已保存的 `language`、`LANPILOT_LANG` 和 Windows 区域设置，最后回退英文。工具名和协议字段不随语言改变。

## 1 控 N 与双向状态

每台新**被控机**都在控制机面板点击「新增设备」接入。清单显示上次保存的局域网 IP、异地地址、连接状态及只读标记，只在窗口打开时轮询。被控机在业务请求执行中和成功结束后 15 秒内高亮来源 IP 和清洗过的自报标签，随后常驻显示最近操控端和经过时间（标签不能证明身份；刷新密钥或重启被控机会清空记录）。暂停时仍可鉴权读取 `/v1/status`，其中的 `read_only` 表示只读状态，不返回来源标签或 IP。成功的读取操作（含 `/v1/info`）也计入活动，健康检查和状态轮询不计入。

先调用 `remote_list_hosts` 查看别名、稳定 `host_id`、界面默认标记、粗粒度状态和异地地址标记。单台被控机可省略主机参数，多台必须显式给出别名或 ID（即使其他设备离线也一样），例如 `remote_info(host="lab")` 或 `lanpilot.exe --host lab status`。默认机仅供界面预选。各主机密钥会原子迁移为 Windows 当前用户 DPAPI 密文，不生成明文备份。在控制机解绑仅移除本地档案，撤销旧凭据请在被控机本地点「刷新密钥」。

## 异地加密组网 · 每次启动默认关闭

1. 先在局域网完成配对。建议按 Tailscale 最小 ACL、ZeroTier 私有审批、自建 WireGuard 的顺序选择，不推荐使用 EasyTier 弱密码公共中继。隧道策略只允许控制机访问被控机指定 TCP 端口，使用与物理网段不重叠的私有或 CGN 隧道地址。
2. 在**控制机**复制本机虚拟专网 IPv4。在**被控机**以普通权限打开绿色版，点「开启异地加密组网」，选中对应虚拟网卡，粘贴控制机的单个隧道 IPv4。核对 InterfaceAlias、被控机本地地址、控制机对端地址后批准单次 UAC。独立规则锁定程序、网卡、本地地址、对端 `/32` 和入站 TCP 端口，阻止边缘遍历；隧道不开放发现 UDP，禁止配对。
3. 在**控制机**选中已配对档案，输入被控机的隧道 IPv4，点「验证并绑定」。双地址共用同一 43 位密钥和同一 TLS 1.3 叶证书，通过短超时只读探测选路，不自动重放写操作；若响应丢失请在被控机核对结果。
4. 被控机等待首次连接或异地操作结束后空闲 15 分钟会自动暂停，只能在本机恢复。「关闭异地并清理」先断开监听，再移除规则。如果取消 UAC 或程序异常退出，请在移动程序前返回原被控机面板重试清理。

## 常用操作

在**被控机**按 **Ctrl+Alt+F12** 单向急停，立即阻断全部业务接口（包括读取），仅保留健康检查和已认证状态查询。热键冲突时按面板显示的 **Ctrl+Alt+F11**，同样只能暂停。重复按键不会恢复，两者都注册失败时以暂停状态启动；恢复必须在被控机本地面板点击「恢复控制」，已撤销的请求不会重新生效。

```powershell
.\lanpilot.exe --host lab status
.\lanpilot.exe health
.\lanpilot.exe info
.\lanpilot.exe exec "Write-Output '来自被控机的中文输出'"
.\lanpilot.exe fs push .\notes.txt 'C:\Transfer\notes.txt'
.\lanpilot.exe fs pull 'C:\Transfer\notes.txt' .\received.txt
.\lanpilot.exe gui screen --monitor 1 --out .\screen.png
```

### 30 个 MCP 工具

- `remote_list_hosts`, `remote_health`, `remote_info`, `remote_exec`
- `remote_fs_list`, `remote_fs_stat`, `remote_fs_read`, `remote_fs_write`, `remote_fs_edit`, `remote_fs_search`, `remote_fs_mkdir`, `remote_fs_move`, `remote_fs_delete`, `remote_fs_upload`, `remote_fs_download`
- `remote_sys_overview`, `remote_sys_processes`, `remote_sys_kill_process`, `remote_sys_eventlog`, `remote_diag_crash`
- `remote_gui_windows`, `remote_gui_screenshot`, `remote_gui_ui_tree`, `remote_gui_window_action`, `remote_gui_mouse`, `remote_gui_keyboard`, `remote_gui_type_text`, `remote_gui_clipboard`, `remote_gui_click_element`, `remote_gui_sequence`

| CLI 分组 | 单机命令 |
| --- | --- |
| 基础 | `status health info exec` |
| `fs` | `list stat read write edit search mkdir move delete push pull` |
| `sys` | `overview ps kill eventlog diag-crash` |
| `gui` | `windows screen ui-tree window mouse key type clipboard click-element sequence` |

子命令支持 `--help`，附加参数可通过 `--data @file.json` 提供。截图使用物理像素并返回缩放信息，支持负坐标多屏。文件分块传输，检查磁盘余量和 SHA-256，传输中请勿修改源文件。

**控制机本地文件。** MCP 可读取控制机配对配置旁 `LanPilot-Transfers\<host_id>\` 目录下直接存放的受支持数据文件，只放允许 AI 传给被控机的内容。工具参数可填 `report.pdf` 或 `capture.png` 这样的文件名，下载和截图须使用新文件名。终端 CLI 仍可指定本地路径。移动控制端或更换配置路径前先移除 MCP 注册，不再需要的私密备份请手动清理。

被控机文件工具保护 Windows 和 Program Files 整个目录树，经授权的命令行仍拥有当前用户的权限。上传必须带长度和 SHA-256，新配置每次上传默认上限 1 GiB。支持的后缀和调整方法见[文件权限与限额](SECURITY.md#file-access-on-both-computers)。

| 现象 | 排查方式 |
| --- | --- |
| 无法连接 | 检查被控机面板、地址、端口、路由、专用网络、防火墙范围和 CIDR。 |
| 401 / 403 / 423 | 重新配对 / 核对来源 IP 和权限 / 在被控机本地恢复。仅 health 成功不能证明密钥有效。 |
| 无截图或 UI 树 | 使用已解锁的交互桌面，目标窗口应可见且未最小化。 |
| 配置异常 | 关闭编辑器，核对严格 JSON 格式，检查备份后重试。 |

## 开发者安装

在 Windows x64 安装带 Tcl/Tk 的 Python 3.12。从项目根目录运行 `.\scripts\install_client.ps1 -LaunchSetup`，脚本自动检测 uv 或 Python，在 `.venv` 安装控制端并打开向导（仅安装时省略开关）。开发双端可运行以下命令：

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[agent,dev]"
.\.venv\Scripts\lanpilot-setup.exe
```

被控端入口是 `.\.venv\Scripts\lanpilot-agent.exe`，仅绿色版被控端可管理防火墙。锁定依赖、测试和打包流程见 [贡献指南](CONTRIBUTING.md)。项目采用 [MIT 许可](LICENSE)，绿色包附第三方许可说明。
