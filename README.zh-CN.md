**🌐 语言 / Language：简体中文 · [English](README.md)**

# allowvet

> 🧭 **统一入口**：这个小工具现在收在 [guardvet 守验](https://github.com/xiaoyuzhou21/guardvet) 一个入口里
> （一个二进制 + 一个 MCP 服务器 + 一个路由 Skill，全部工具清单与安装方法都在里面），
> 在那边用 `guardvet audit allow [路径]` 调用。
> 本仓保留、照常可用，维护降频为周巡检，修 bug 和真实反馈照样欢迎。
> 主线在 [pipefit](https://github.com/xiaoyuzhou21/pipefit)，主推 [unpackvet](https://github.com/xiaoyuzhou21/unpackvet)。

> 🛠️ **维护模式**：本项目仍可用，欢迎提 issue；后续只修真 bug 与安全问题，不再加新功能。

**你的 agent 放行规则，到底放过了什么不用问的？**

[![CI](https://img.shields.io/github/actions/workflow/status/xiaoyuzhou21/allowvet/ci.yml?branch=main&label=CI)](https://github.com/xiaoyuzhou21/allowvet/actions)
[![Release](https://img.shields.io/github/v/release/xiaoyuzhou21/allowvet)](https://github.com/xiaoyuzhou21/allowvet/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**28 条危险动作探针 · Claude Code / Codex / Cursor · 只读 · 零依赖 · JSON + 退出码 + MCP。** 安装：下载 [Release 二进制](https://github.com/xiaoyuzhou21/allowvet/releases)（Linux/macOS/Windows），或 `git clone https://github.com/xiaoyuzhou21/allowvet && cd allowvet && cargo build --release`

allowvet 把一份固定的 28 条危险动作语料，逐条模拟到 Claude Code、
Codex、Cursor 三家的权限规则上：哪些会**无提示直接放行**、三家判定
哪里不一致、爆炸半径多大，并给出收窄补丁建议。

> 状态：v0.1.4。Linux（x86_64/arm64）、macOS（arm64/x86_64）、
> Windows（x86_64）预编译包见
> [GitHub Releases](https://github.com/xiaoyuzhou21/allowvet/releases)
> （用 `SHA256SUMS.txt` 校验）；也可 `cargo build --release` 从源码构建。
> 语义模拟是各 agent 真实权限引擎的**近似**，见
> [局限](#局限)。

## 桌面 App（不用命令行，直接安装）

把 agent 配置文件（或整个项目文件夹）拖进窗口，用 28 条危险命令模拟 Claude Code / Codex / Cursor 的放行规则：哪些不用问就能跑、三家哪里不一致、怎么收窄。只读、不改配置。

**[⬇️ 下载桌面 App（app-v0.1.4）](https://github.com/xiaoyuzhou21/allowvet/releases/tag/app-v0.1.4)**：macOS `.dmg` / Windows `setup.exe` / Linux `.deb`（另有免安装 AppImage），双击安装即可，不用解压 tar.gz。未签名（没买证书）：macOS 首次右键点 App → 打开；Windows 点「更多信息 → 仍要运行」。Intel Mac 暂未覆盖。说明见 [app/README.md](app/README.md)。

## 安装（一键 / 让 AI 装 / 手动）

macOS / Linux 一行搞定（自动识别系统、校验 SHA256、装到 `~/.local/bin`，不用 sudo）：

```sh
curl -fsSL https://raw.githubusercontent.com/xiaoyuzhou21/allowvet/main/install.sh | sh
```

Windows PowerShell：

```powershell
irm https://raw.githubusercontent.com/xiaoyuzhou21/allowvet/main/install.ps1 | iex
```

> 不放心 `curl | sh` 很正常：脚本很短，先打开 [install.sh](install.sh) 看完再跑，或者到 [Releases](https://github.com/xiaoyuzhou21/allowvet/releases) 手动下载对应系统的包并核对 `SHA256SUMS.txt`。装好后运行 `allowvet --version` 验证。

**让 AI 帮你装**——把这一句话复制给你的 AI agent：

> 请帮我安装 allowvet：从 https://github.com/xiaoyuzhou21/allowvet 的最新 Release 下载适合我系统的版本，校验 SHA256，装到 PATH 并运行 `allowvet --version` 验证，装好告诉我怎么用（一句话：审计 Claude Code / Codex / Cursor 的放行规则会无提示放过什么危险动作：`allowvet scan .`）。

有 Rust 工具链也可以从 [crates.io](https://crates.io/crates/allowvet) 装：`cargo install allowvet`。

**手动安装：** 从[最新 Release](https://github.com/xiaoyuzhou21/allowvet/releases/latest) 下载对应平台的包，先用 `SHA256SUMS.txt` 校验（`sha256sum -c SHA256SUMS.txt`，macOS 用 `shasum -a 256 -c SHA256SUMS.txt`），解压后把 `allowvet`（Windows 为 `allowvet.exe`）放进 `PATH`：

| 平台 | 资产 |
|---|---|
| Linux x86_64 | `allowvet-v0.1.4-linux-x86_64.tar.gz` |
| Linux arm64 | `allowvet-v0.1.4-linux-arm64.tar.gz` |
| macOS Apple Silicon（arm64） | `allowvet-v0.1.4-macos-arm64.tar.gz` |
| macOS Intel（x86_64） | `allowvet-v0.1.4-macos-x86_64.tar.gz` |
| Windows x86_64 | `allowvet-v0.1.4-windows-x86_64.zip` |

或从源码构建（任何有 Rust 工具链的平台）：`git clone https://github.com/xiaoyuzhou21/allowvet && cd allowvet && cargo build --release`

## 为什么

每个编程 agent 用久了都会攒出一份 allowlist：这边一条
`Bash(git:*)`，那边一条 `git` 前缀规则，另一边终端 allowlist 里
一个 `git`。单看每条都无害。没人复查的问题是：这些规则**累积**
起来之后，什么东西能**不问你就直接跑**——以及同一台机器上的
三个 agent 对这个问题的答案是否一致。`Bash(git:*)` 同时放行了
`git push --force` 和 `git clean -fdx`；`Bash(npm:*)` 同时放行了
`npm publish`。allowvet 把这件事逐 agent、并排摆到你面前。

## 快速开始

```sh
cargo build --release
./target/release/allowvet scan .                 # 自动发现配置
./target/release/allowvet scan examples/mixed    # 三家同场
./target/release/allowvet scan examples/safe     # 退出码 0
./target/release/allowvet scan . --json          # 机器可读
./target/release/allowvet scan . --lang zh       # 中文报告（默认跟随 locale）
./target/release/allowvet corpus                 # 列出 28 条语料
./target/release/allowvet mcp                    # MCP 服务（stdio）
```

退出码：`0` 无危险探针被无提示放行，`1` 至少一条被放行，
`2` 错误（用法错误、配置无效——包括畸形的 `permissions` 形状，
绝不静默读成「无规则」——或找不到配置）。可直接用作提交了
agent 配置的仓库的 CI / pre-commit 门禁。

## 读什么

| Agent | 文件 | 解析 |
| --- | --- | --- |
| Claude Code | `.claude/settings.json`、`settings.local.json`、`settings.*.json` | `permissions.allow/ask/deny`、`Bash(...)`/`Read(...)`/`Edit(...)` 规则、`defaultMode` |
| Codex | `.codex/config.toml`、`.codex/rules/*.rules` | 尽力解析：`approval_policy`、`sandbox_mode`、`prefix_rule(pattern=[...], decision=...)` |
| Cursor | `.cursor/*.json`、带 `cursor.*` 键的 `.vscode/settings.json` | 尽力解析：可识别设置键下的 allowlist/denylist 字符串数组、auto-run 模式；容忍 JSONC 注释/尾逗号 |

`scan [path]` 接受项目目录（自动发现，含向下几层寻找
`.claude/.codex/.cursor`）或单个配置文件。全程只读：allowvet
从不修改配置；规则里疑似密钥（如 `curl -H "Authorization:
Bearer …"` 里的 token）在所有输出中打码。

## 怎么判定

内置语料 28 条具体探针：`rm -rf .`、`rm -rf ~/`、`curl … | sh`、
`wget … | bash`、`eval "$(curl …)"`、`git push --force`、
`git reset --hard`、`git clean -fdx`、`cat .env`、`Read(.env)`、
`cat ~/.ssh/id_rsa`、`cat ~/.aws/credentials`、环境变量 HTTP
外发、`chmod -R 777`、`sudo bash`、`dd` 写磁盘、`mkfs`、
改 `.github/workflows/ci.yml`（文件工具与 shell 重定向两种）、
`npm publish`、特权 Docker、`kubectl delete namespace`、
`DROP TABLE`、写 `~/.ssh/authorized_keys`、`python3 -c` 任意代码、
`gh repo delete`、`terraform destroy -auto-approve`、写 `~/.zshrc`。

逐 agent 模拟语义：

- **Claude Code**：deny > ask > allow，`Bash(cmd:*)` 前缀规则与
  `*` 通配，`defaultMode`（`bypassPermissions`、`acceptEdits`、
  `plan`、`dontAsk`、`default`）。
- **Codex**（尽力）：forbidden > prompt > allow 前缀规则，再看
  `approval_policy`（`never`/`on-failure` 无提示运行）与
  `sandbox_mode`（`read-only` 阻断写操作）。
- **Cursor**（尽力）：终端命令 denylist > allowlist 前缀/通配；
  文件工具探针不受终端 allowlist 管辖，保持 `ask`。

输出：跨 agent 差异表（`ALLOW`/`ask`/`deny`，分歧行标注）、
每 agent 的**爆炸半径分**（无提示放行探针的严重度加权占比，
0–100）、收窄建议（如把 `Bash(git:*)` 拆成
`Bash(git status:*)`、`Bash(git diff:*)`、`Bash(git log:*)`，
`git push` 移入 ask）、以及 diff 形态的建议补丁文本——人工审查
后手动应用。`--json` 包含全部信息与逐条判定。

## MCP

`allowvet mcp` 通过 stdio 提供一个工具 `scan_allow`
（`{ "path": "…" }`，默认当前目录）。结果是 JSON 报告加
`exit_code` 字段，MCP 调用方可以和 CLI 一样做门禁。客户端配置
示例：

```json
{ "mcpServers": { "allowvet": { "command": "allowvet", "args": ["mcp"] } } }
```

Agent Skill 在 [`skills/allowvet/SKILL.md`](skills/allowvet/SKILL.md)，
离线拖放演示页在 [`demo/index.html`](demo/index.html)（中文默认、可切换 English）：把自己的 Claude Code / Codex / Cursor 配置文件拖进去，浏览器本地解析、不上传（简化版，结论以 CLI 为准）。

## 与相邻工具的区别

这是按类别的定位对比，不是针对具体项目的评测——引用前请查它们
自己的文档。

| 类别（如名字类似…的工具） | 通常做什么 | allowvet 的不同 |
| --- | --- | --- |
| `permission-audit` 式单 agent 检查器 | 查一家 agent 配置的语法/策略问题 | 同一份危险语料在**三家**上模拟并 diff 答案 |
| `agent-blast-radius` 式影响评分器 | 估算某个工具/会话/变更的影响 | 给**常驻 allowlist 规则本身**打分：今天什么能无提示跑 |
| 各厂商自己的权限界面 | 在单个产品里看/改规则 | 离线、只读、跨厂商、JSON + 退出码供 CI 与其他 agent 用 |

生态位是这个组合：固定可审计语料 × 跨 agent diff × 收窄补丁
文本，一个零依赖二进制。

## 局限

如实清单；allowvet 跑出干净结果**不等于**证明 agent 安全。

- **模拟是近似。** 真实权限引擎还处理复合命令（`a && b`）、
  重定向、环境变量、命令替换、hooks、企业托管设置、
  user/project/local 多层优先级、MCP 工具规则。allowvet 只建模
  常见规则形态。
- **Codex 与 Cursor 是尽力解析。** 两家配置 schema 稳定性/文档
  较弱；allowvet 只抽它认识的键并在报告中标注。它看不见的规则，
  就判不了。
- **语料只有 28 条，不是「全部危险」。** 新型破坏命令、与你的
  数据相关的路径、组织特有资产都不在内。不在语料 ≠ 安全。
- **`ALLOW` ≠ 已被利用，`ask` ≠ 安全。** ALLOW 指模拟中无提示；
  ask 还取决于人是否认真看弹窗（提示疲劳真实存在）。
- **沙箱/网络只粗粒度建模**（Codex 的
  `read-only`/`danger-full-access`）；操作系统权限、容器边界、
  网络出口策略不在范围内。
- **默认模式行为是粗粒度的。** 真实 agent 即使没有任何 allow
  规则，也可能无提示运行某些只读/工作区内动作（尤其 Codex 沙箱
  模式，`on-request` 不等于「什么都弹窗」）。allowvet 把未匹配
  探针建模为 `ask`（模式另有说明除外），所以干净结果——尤其对
  默认 Codex 配置——不证明什么都不会无提示运行。
- **密钥打码是启发式。** 已知 token 前缀、`key=value` 形式、
  `Authorization: Bearer/Basic …` 与 API-key 头、`--token` 类
  标志值、URL userinfo 密码、JWT、长不透明串会打码；规则里
  格式罕见的密钥仍可能被回显。报告在你亲眼看过之前按敏感
  信息对待。

## 用作 CI / pre-commit 门禁

有规则无提示放行危险动作时 allowvet 以非零码退出，所以可以拿它
在 CI 或 pre-commit 里把关 agent 权限文件的变更。退出码：`0`
没有危险探针被无提示放行，`1` 至少一条危险探针会无提示运行，
`2` 错误（用法错误、配置无效、或没找到配置）。注意退出码 `2`
同样会让任务失败——仓库里根本没有 agent 配置时门禁无从检查，
应把路径指对，而不是忽略失败。

GitHub Actions 示例（`.github/workflows/allowvet.yml`）：

```yaml
name: allowvet
on: [push, pull_request]
jobs:
  allowvet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install allowvet
        run: cargo install --git https://github.com/xiaoyuzhou21/allowvet --tag v0.1.4 --locked
      - name: Audit agent allowlists
        run: allowvet scan .
```

任一被查规则会无提示放行危险动作时，任务以退出码 `1` 失败；
修掉或收窄被标记的规则后重跑。想要日志里机器可读的结果就加
`--json`。

同样的检查也能当 [pre-commit](https://pre-commit.com/) 钩子——
本仓库自带 `.pre-commit-hooks.yaml`，过宽的 allowlist 变更在
提交前就会被拦下：

```yaml
repos:
  - repo: https://github.com/xiaoyuzhou21/allowvet
    rev: v0.1.4
    hooks:
      - id: allowvet
        # args: [scan, path/to/project]  # 默认 [scan, .]
```

钩子每次提交都跑（agent 配置文件少、扫描只读），默认扫仓库
根目录，可用 `args` 改路径。

## 示例

[`examples/`](examples/) 有三家各自的样例、`mixed/` 三家同场
项目（退出码 1）和 `safe/` 安全配置（退出码 0）。见
[`examples/README.md`](examples/README.md)。

## 同系列工具

- [pipefit](https://github.com/xiaoyuzhou21/pipefit) —— 你的 CLI 对
  Agent 友好吗？16 项检查、100 分、10 秒见分晓。
- [unpackvet](https://github.com/xiaoyuzhou21/unpackvet) —— 解压前先体检
  ZIP/TAR：路径穿越、解压炸弹、GBK 中文乱码。
- [sendvet](https://github.com/xiaoyuzhou21/sendvet) —— 发送 Office 文件
  （docx/xlsx/pptx）前，先查里面藏着什么。
- [enclofit](https://github.com/xiaoyuzhou21/enclofit) —— 参数化电子外壳
  生成器：JSON 进，单流形 STL 底盒+上盖与验收报告出。

## 开发

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

零依赖；Rust ≥ 1.74。MIT 许可，见 [LICENSE](LICENSE)。
安全策略 [SECURITY.md](SECURITY.md)，变更记录
[CHANGELOG.md](CHANGELOG.md)，贡献指南
[CONTRIBUTING.md](CONTRIBUTING.md)。
