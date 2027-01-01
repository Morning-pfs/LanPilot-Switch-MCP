[English](README.md) | [简体中文](README_ZH.md) | [日本語](README_JA.md)

# LanPilot Switch v1.0.0

**制御側 PC**（AI クライアントや CLI を動かす側）から、管理権限のある 1 台以上の Windows **被制御側 PC**（操作対象）を遠隔操作します。被制御側 PC のパネルを開いている間だけ待ち受け、**X** または終了ボタンでポートを解放して管理対象のジョブを終了します。常駐サービスや自動起動の登録はありません。

初回リリースでは TLS 1.3 を使い、インストールごとのリーフ証明書を固定します。トークンによって被制御側 PC のユーザー権限でコマンド、ファイル、デスクトップの操作が可能になります。重要な要求は個別に確認し、インターネットには公開しないでください。[セキュリティ情報](SECURITY.md)も参照してください。

> **ゲームとアンチチートに関する注意：** 本ソフトは商用コード署名のない個人開発ビルドであり、リモート入力（`SendInput`）、画面取得、プロセス参照機能を備えています。アンチチートを採用したオンライン／マルチプレイゲーム（ACE、EAC、BattlEye、Vanguard、GameGuard など）を起動する前に、**被制御側 PC の `LanPilot-Agent.exe` を完全に終了してください**。オンラインゲーム上でのリモート操作や自動化は行わないでください。常駐サービスはないため、ウィンドウを閉じれば完全に終了します。

**モデルや認証方式を問わず使えます。** 標準 MCP のツール呼び出しに対応したクライアントで、公式サブスクリプションのログイン、自分の API キー（OpenAI、Anthropic、DeepSeek など）、第三者の中継 API、Ollama や LM Studio のローカルモデルを利用できます。CLI からの直接操作も可能です。モデルの認証情報はクライアントで管理し、被制御側 PC との接続には別途ペアリングが必要です。

## Windows x64 のインストール

**1. 先にダウンロードします。** 信頼できるリポジトリの GitHub Release **v1.0.0** から `install_lanpilot.ps1` と `install_lanpilot.cmd` を新しい非共有フォルダーに保存します。個人開発のオープンソース配布物で、商用コード署名証明書による署名はありません。Windows SmartScreen に発行元不明と表示される場合があります。保護機能は有効にしておいてください。

**2. 実行前に確認します。** 信頼できる `SHA256SUMS.txt` と各スクリプトや ZIP の SHA-256 を照合することをお勧めします。[GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) で一覧を含む各ファイルのビルド来歴も検証できます。リリース用ワークフローとソースのコミットが `v1.0.0` に対応することを確認してください。以下は PowerShell スクリプトの例です。

```powershell
Get-FileHash .\install_lanpilot.ps1 -Algorithm SHA256
gh attestation verify .\install_lanpilot.ps1 --repo Morning-pfs/LanPilot-Switch-MCP
```

**3. ローカルで実行します。** 検証に失敗したら中止してください。`install_lanpilot.cmd` をダブルクリックし、**1 · 被制御側 PC（Agent）** または **2 · 制御側 PC（Client / AI 側）** を選びます。オンラインではハッシュ一覧を別のフォルダーに置きます。オフラインでは `SHA256SUMS.txt` と対象の `LanPilot-Switch-Agent-Win64.zip`（被制御側）または `LanPilot-Switch-Client-Win64.zip`（制御側）をスクリプトと同じ場所に置きます。配布版は ZIP を一覧と内蔵のハッシュ値の両方で検証します。確認済みの ZIP を専用の非共有フォルダーに展開しても利用できます。`_internal` は EXE の横に残してください。

自動化の例は `.\install_lanpilot.ps1 -Role client -LocalDist . -NoLaunch` です。`-Role` は `agent`（被制御側）または `client`（制御側）、`-InstallDir` には新規の場所を指定します。既定では `%LOCALAPPDATA%\LanPilot Switch\Agent` または `Client` に配置し、デスクトップにショートカットを作成して起動します。既存のフォルダーやショートカットは上書きしません。

## ペアリングと接続

1. **被制御側 PC** で一般ユーザーとして `LanPilot-Agent.exe` を開き、LAN アドレスを確認します。`allow_cidrs` を制御側 PC の LAN IPv4 の `/32` に絞り再起動します。必要に応じて配布版の許可ボタンを押します。UAC はこの規則操作だけに適用され、対象は EXE、Private、LocalSubnet、TCP 18765 と検出用 UDP 18766 です。広範な許可は避けてください。
2. **被制御側 PC** で **新しい PC とペアリング（60 秒）** を選択します。**制御側 PC** で `LanPilot-Setup.exe` を開き、信頼できるプライベートネットワークを確認して検索するか、被制御側 PC の IP とポートを入力します。起動時のブロードキャストはありません。二重ルーターでは IP を入力するか同一サブネット / AP モードに変更してください。初回の 6 桁のペアリングは直結した物理 LAN に限ります。被制御側 PC で相手を確認します。成功 1 回または認証失敗 3 回で終了します。
3. 制御側 PC の AI アプリを閉じて、機密情報を含まない固有の別名と先頭のゼロを含む 6 桁を入力します。**確認して保存** または選択した AI への接続を選びます。証明書と認証を確認してから保存します。証明書の変更には再ペアリングの確認が必要です。接続後にアプリを再起動します。コードを空欄にすると元の証明書を再使用します。手動で受け渡す JSON は秘密として扱い、クリップボード履歴を消去してください。
4. アンインストールする前に**制御側 PC** で対象の MCP 登録を削除します。**被制御側 PC** は元の場所とポートでトンネルを無効化し、LAN 規則も削除します。規則の削除を確認し、両方のアプリを閉じます。設定、バックアップ、転送データを保護し、導入したファイルと対応するショートカットだけを削除します。再インストールには新しいフォルダーを使います。

**検出とネットワーク**　被制御側 PC の既定の表示名は `LanPilot` です。設定で `discovery_name` に別名を指定できます。被制御側 PC の画面で IP を確認してください。既定では対象となる物理アダプターのプライベート IPv4 とループバックで待ち受けます。特定の IPv4 を使う場合は `host` を設定します。設定やネットワークを変更したら再起動してください。自動検出できない場合は IP とポートを直接入力します。

**権限とトークン。** 許可されたコマンドやキーボード、マウス操作は被制御側 PC の現在の Windows ユーザー権限で動作します。サンドボックス機能はありません。ユーザー専用の NTFS ACL が他のアカウントからのアクセスを制限します。制御側 PC と被制御側 PC は Windows CurrentUser DPAPI でトークンを暗号化し、設定のバックアップだけが流出した場合の漏えいを防ぎます。同じユーザー権限で動くマルウェアは防げません。被制御側 PC は起動時に有効な旧トークンを移行し、平文のバックアップを残しません。以前のコピーや手動エクスポートは厳重に管理してください。

### 設定ファイル（制御側 PC）

| クライアント | 検出する場所 |
| --- | --- |
| Antigravity | `~/.gemini/config/mcp_config.json` |
| Claude Desktop | `%APPDATA%\Claude\claude_desktop_config.json` |
| Codex | `~/.codex/config.toml` |
| Cursor | `~/.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |

Codex は TOML の `mcp_servers.lanpilot` を使用し、`CODEX_HOME` に対応します。JSON クライアントは `mcpServers.lanpilot` を使用します。厳密な UTF-8 JSON を扱い、コメント、重複キー、不正な構造、他製品の同名項目は拒否します。元のバイト列を保存してから JSON を整形し、ファイルへのアクセスを現在のユーザーに制限します。「MCP JSON をコピー」にはこの PC の絶対パスを含み、トークンは含みません。

### 被制御側 PC の読み取り専用モードと制御側 PC の Codex 承認設定

**操作の範囲は被制御側 PC で決めます。** 被制御側 PC の上部にある「読み取り専用」は本体でのみ切り替えられます。初期値はオフで、被制御側 PC の `config.json` に保存されます。オンにすると進行中の書き込み許可を取り消し、コマンド実行、プロセス終了、ファイルやクリップボードの変更、入力、ウィンドウ操作を HTTP 403 で拒否します。完了した処理は元に戻りません。ファイルの閲覧やダウンロード、クリップボードの読み取り、画面取得、診断は可能です。外部プログラムが必要な GPU 情報の取得は省略します。読み取りも止めるには緊急停止してください。

**承認の設定は制御側 PC で行います。** Codex を閉じ、セットアップ画面で Codex にチェックを入れ、承認モードを選んで登録した後、Codex を再起動します。`default_tools_approval_mode` は `[mcp_servers.lanpilot]` にのみ書き込まれ、登録解除時にテーブルごと削除されます。他のクライアントやコピー用の JSON には入りません。

- `writes`（推奨の初期値）は `ToolAnnotations` で読み取り専用とした 12 個を確認不要とし、残り 18 個で確認を求めます。内訳は破壊的操作 7 個と、その他の変更や対話を伴う操作 11 個です。ダウンロード、クリップボード、画面取得、クラッシュ診断はすべて確認対象です。画面取得とクラッシュ診断は `out` を省略しても確認が必要で、指定すると制御側 PC の転送フォルダーに画像を新規保存できます。拡張子（`.png`、`.jpg`、`.jpeg`）で画像形式が決まります。形式を明示する場合は拡張子と一致させてください。クラッシュ診断で `out` を使う場合は `screenshot=true` が必要です。
- `approve` は全ツールを確認なしで許可します。信頼できる無人処理に限って使用してください。被制御側 PC の読み取り専用と緊急停止は引き続き有効です。
- `auto` は Codex の方針に従い、毎回の確認は保証されません。毎回確認する場合はクライアントの方針と [Codex MCP 設定](https://developers.openai.com/codex/mcp/) の `prompt` も確認してください。

**Windows の Codex サンドボックス**　OpenAI Codex CLI などで、制限付きシェルが `CodexSandboxOnline` のような低権限の別アカウントを使う場合は、通常のログインユーザーで `LanPilot-Setup.exe` が登録した **MCP モード（`lanpilot-mcp.exe`）** を使ってください。単一ユーザー用の NTFS ACL で `config.json` を保護しているため、サンドボックスのシェルから直接 CLI で読み取らないでください。ACL を緩める必要はありません。変更した各設定ファイルについて最新のバックアップを 5 件まで保持します。

ポータブル版は各 EXE の隣に `config.json` を保存します。ソース版は `%LOCALAPPDATA%\LanPilot Switch` 配下の `client`（制御側）と `agent`（被制御側）を使用します。`--config` または `LANPILOT_CONFIG` で指定する場合も両側で分けます。`LANPILOT_HOST` は無視されます。`LANPILOT_CLIENT` は自己申告の監査ラベルです。独立した外部サービスでは登録端末のない別の設定を用意し、`LANPILOT_URL` と専用の `LANPILOT_TOKEN` を一緒に指定します。MCP 設定にトークンを記録しないでください。

両画面で English、简体中文、日本語、繁體中文を即時切り替えできます。保存した `language`、`LANPILOT_LANG`、Windows の地域設定、英語の順に選択します。ツール名と JSON のキーは共通です。

## 1 対 N と双方向の状態表示

各**被制御側 PC** を制御側 PC の「端末を追加」から登録します。前回の LAN IP、トンネルの有無、接続状態、読み取り専用の表示を一覧で確認できます。画面を開いている間だけ更新します。被制御側 PC は要求の実行中と成功後 15 秒間、接続元 IP と整形した自己申告ラベルを強調し、その後はトークンの更新または再起動まで直近の操作元と経過時間を表示します。ラベルは本人確認には使えません。一時停止中も認証済みの `/v1/status` で `read_only` を取得できます。操作元のラベルや IP は返さず、操作時間も延長しません。`/v1/info` などの読み取り成功も操作に含みます。ヘルスチェックと状態の定期取得は含みません。

`remote_list_hosts` で別名、固定 `host_id`、画面の既定選択、状態、トンネルの有無を確認します。1 台なら host を省略できます。2 台以上では他がオフラインでも毎回別名か ID を指定します。例は `remote_info(host="lab")` と `lanpilot.exe --host lab status` です。既定値は画面の初期選択にのみ使います。トークンは現在の Windows ユーザーの DPAPI に一括移行し、平文のバックアップを作りません。制御側 PC での登録解除はローカル設定だけを削除します。アクセスを取り消すには被制御側 PC 本体で「トークンを更新」を選んでください。

## 暗号化トンネル · 起動時は無効

1. 先に LAN でペアリングします。最小 ACL の Tailscale、参加承認制のプライベート ZeroTier、自前の WireGuard の順に推奨します。弱いパスワードの EasyTier 公開リレーは避けてください。トンネルは制御側 PC から被制御側 PC の指定 TCP ポートだけに制限し、物理 LAN と重複しないプライベートまたは CGN アドレスを使います。
2. **制御側 PC** で検出されたトンネルの IPv4 をコピーします。一般ユーザーで**被制御側 PC** の配布版を開き、仮想アダプターを選択し、制御側 PC のトンネル IPv4 を 1 個入力します。InterfaceAlias、ローカル IP、相手の IP を確認して UAC を承認します。専用規則はプログラム、インターフェイス、ローカル IP、相手 `/32`、受信 TCP ポートを限定し、エッジトラバーサルを禁止します。トンネルでは検出用 UDP とペアリングを使用できません。
3. **制御側 PC** の登録端末に被制御側 PC のトンネル IPv4 を入力して確認・登録します。両方のアドレスは同じ 43 文字のトークンと固定した TLS 1.3 証明書を共有します。短い読み取り専用の確認で経路を選択します。書き込みは自動再送しません。応答が失われた場合は被制御側 PC で結果を確認してください。
4. 初回接続の待機またはトンネルの無操作が 15 分続くと自動停止します。再開は被制御側 PC のみです。無効化すると先に待ち受けを止め、次に規則を削除します。UAC をキャンセルした場合や異常終了時は、移動前に元の被制御側 PC で規則削除を再試行してください。

## 操作方法

**被制御側 PC** の **Ctrl+Alt+F12** は緊急停止専用です。読み取りを含むすべての業務操作を直ちに遮断します。ヘルスチェックと認証済みの状態照会は可能です。競合時の **Ctrl+Alt+F11** も停止専用で、再度押しても再開しません。両方登録できない場合は停止状態で起動します。再開するには被制御側 PC 本体の画面で「操作を再開」をクリックしてください。取り消した要求は再開されません。

```powershell
.\lanpilot.exe --host lab status
.\lanpilot.exe health
.\lanpilot.exe info
.\lanpilot.exe exec "Write-Output '被制御側 PC からの応答'"
.\lanpilot.exe fs push .\notes.txt 'C:\Transfer\notes.txt'
.\lanpilot.exe fs pull 'C:\Transfer\notes.txt' .\received.txt
.\lanpilot.exe gui screen --monitor 1 --out .\screen.png
```

### 30 個の MCP ツール

- `remote_list_hosts`, `remote_health`, `remote_info`, `remote_exec`
- `remote_fs_list`, `remote_fs_stat`, `remote_fs_read`, `remote_fs_write`, `remote_fs_edit`, `remote_fs_search`, `remote_fs_mkdir`, `remote_fs_move`, `remote_fs_delete`, `remote_fs_upload`, `remote_fs_download`
- `remote_sys_overview`, `remote_sys_processes`, `remote_sys_kill_process`, `remote_sys_eventlog`, `remote_diag_crash`
- `remote_gui_windows`, `remote_gui_screenshot`, `remote_gui_ui_tree`, `remote_gui_window_action`, `remote_gui_mouse`, `remote_gui_keyboard`, `remote_gui_type_text`, `remote_gui_clipboard`, `remote_gui_click_element`, `remote_gui_sequence`

| CLI グループ | 端末ごとのコマンド |
| --- | --- |
| 基本 | `status health info exec` |
| `fs` | `list stat read write edit search mkdir move delete push pull` |
| `sys` | `overview ps kill eventlog diag-crash` |
| `gui` | `windows screen ui-tree window mouse key type clipboard click-element sequence` |

各サブコマンドの `--help` と追加引数の `--data @file.json` を利用できます。画像は物理ピクセルと倍率情報を使い、負の座標の複数画面にも対応します。ファイルは分割転送し、空き容量と SHA-256 を確認します。転送中の編集は避けてください。

**制御側 PC のファイル。** MCP は制御側 PC のペアリング設定と同じ場所にある `LanPilot-Transfers\<host_id>\` 直下の対応データファイルを読み取れます。AI が被制御側 PC に送信してよいものだけを置き、`report.pdf` や `capture.png` のようなファイル名を指定します。ダウンロードと画像保存には新しい名前が必要です。CLI はローカルパスを指定できます。制御側 PC の移動や設定パスの変更前に MCP 登録を解除し、不要なバックアップは手動で削除します。

被制御側 PC のファイルツールは Windows と Program Files の配下も保護します。許可したコマンドはユーザー権限で動作します。アップロードには長さと SHA-256 が必要です。初期上限は 1 回 1 GiB です。拡張子と変更方法は[ファイル権限と制限](SECURITY.md#file-access-on-both-computers)を参照してください。

| 症状 | 確認点 |
| --- | --- |
| 接続できない | パネル、IP、ポート、経路、プライベート設定、規則と CIDR |
| 401 / 403 / 423 | 再ペアリング / IP と権限 / 被制御側 PC で再開。health だけでは認証を確認できません。 |
| 画面や UI ツリーを取得できない | デスクトップのロック解除とウィンドウの表示状態 |
| 設定エラー | エディターを閉じ、JSON の形式とバックアップを確認 |

## 開発者向け

Windows x64 と Tcl/Tk 付き Python 3.12 を使用します。プロジェクト直下で `.\scripts\install_client.ps1 -LaunchSetup` を実行すると uv または Python を検出し、`.venv` に制御側を導入して画面を開きます。インストールのみの場合はスイッチを省きます。両側の開発には次の手順を使用します。

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[agent,dev]"
.\.venv\Scripts\lanpilot-setup.exe
```

被制御側の起動は `.\.venv\Scripts\lanpilot-agent.exe` です。ファイアウォール設定は配布版の被制御側でのみ利用できます。[貢献ガイド](CONTRIBUTING.md) に依存関係、テスト、ビルド手順があります。[MIT ライセンス](LICENSE) を採用し、配布版に第三者ライセンスを添付します。
