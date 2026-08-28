# Personal RAG

一个本地优先的个人 AI 学习与 RAG 知识库应用。它使用 Python、FastAPI 和 Qdrant embedded 提供检索与问答后端，使用 React + Vite 提供网页界面，并保留 Windows 桌面构建和本地 DSH 插件源码。

> [!IMPORTANT]
> 这是源码仓库，不是开箱即用的安装包。仓库不包含你的 Obsidian Vault、索引、模型、API Key 或个人数据。第一次使用前必须完成下面的环境安装、`.env` 配置和索引初始化。

> [!WARNING]
> 运行 `uv sync`、首次索引、前端构建、桌面构建或启动新服务前，确保可用物理内存至少 12 GiB、commit headroom 至少 20 GiB，并且没有竞争中的 Python、测试、模型、构建或视频编码负载。Windows 一键启动器会自动检查这些条件并在不足时安全拒绝启动；手动运行其他重负载命令前请先执行下方资源预检。

## 功能概览

- 为本地 Markdown / Obsidian Vault 建立隔离的向量索引；
- 在浏览器中检索、问答、查看引用来源和历史会话；
- 支持 DeepSeek、OpenAI、Anthropic、自定义 OpenAI-compatible 以及本地模型；
- 将 AI 研究、个人记忆和 AI 活动放在三个物理隔离的 profile 中；
- `personal_memory` 与 `ai_activity` 默认禁止云端输出；
- 提供日报、报告、Inbox 整理和 AI 活动同步等进阶工作流。

## 开始前准备

### 系统与软件

| 项目 | 要求 | 说明 |
|---|---|---|
| 操作系统 | Windows 10/11 64 位 | 根目录一键脚本和桌面构建以 Windows 为目标 |
| Git | 当前稳定版 | 用于克隆和更新源码 |
| uv | 当前稳定版 | 管理 Python 版本、虚拟环境和依赖 |
| Python | 3.11 或 3.12 | 推荐 3.12；运行 `uv sync --python 3.12` 时可由 uv 自动安装，无需单独安装 |
| Node.js | 20 或更高版本 | 必须同时包含 npm，用于 React 前端 |
| Obsidian | 可选 | Vault 本质是普通 Markdown 目录，不安装 Obsidian 也能运行 |
| 磁盘空间 | 建议至少预留 10 GiB | Python 依赖、前端依赖和 Hugging Face 模型缓存会占用空间，实际大小取决于模型 |
| 内存 | 启动新负载时至少 12 GiB 可用 | 这是启动器的安全门槛，不是总内存容量 |
| Commit headroom | 至少 20 GiB | 建议启用 Windows 系统管理的分页文件 |

可以使用 `winget` 安装 Git 和 Node.js：

```powershell
winget install --id Git.Git -e
winget install --id OpenJS.NodeJS.LTS -e
```

使用 uv 官方安装命令安装 uv：

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

安装完成后关闭并重新打开 PowerShell，然后检查版本：

```powershell
git --version
uv --version
node --version
npm --version
```

如果命令无法识别，请先重新登录 Windows；仍无效时检查对应程序是否已加入 `PATH`。

### 资源预检

在安装 Python 依赖、建立索引或构建程序前，先执行：

```powershell
$operatingSystem = Get-CimInstance Win32_OperatingSystem
$memoryCounters = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory

$freePhysicalGiB = [math]::Round(
    $operatingSystem.FreePhysicalMemory * 1KB / 1GB,
    2
)
$commitHeadroomGiB = [math]::Round(
    ($memoryCounters.CommitLimit - $memoryCounters.CommittedBytes) / 1GB,
    2
)

[pscustomobject]@{
    FreePhysicalGiB = $freePhysicalGiB
    CommitHeadroomGiB = $commitHeadroomGiB
}
```

只有 `FreePhysicalGiB >= 12` 且 `CommitHeadroomGiB >= 20` 时才继续重负载步骤。若 commit headroom 不足，可在 Windows 的“查看高级系统设置 → 性能 → 高级 → 虚拟内存”中启用“自动管理所有驱动器的分页文件大小”，重启后重新检查。安装和索引期间不要同时运行其他模型、Python、前端构建或视频编码任务。

## 快速开始

下面这组命令使用仓库内、已被 Git 忽略的 `vault/` 作为示例知识库。请在普通 PowerShell 中逐行执行：

```powershell
git clone https://github.com/3230390742/personal-rag-public.git
Set-Location .\personal-rag-public

Copy-Item .env.example .env
New-Item -ItemType Directory -Force .\vault | Out-Null

uv sync --python 3.12 --extra dev
uv run personal-rag index --profile ai_research

.\启动知识库.cmd
```

启动成功后，默认浏览器会打开 <http://127.0.0.1:8010/>。服务在启动窗口中前台运行；不要关闭该窗口。

停止服务时按 `Ctrl+C`，或者另开一个 PowerShell 执行：

```powershell
.\停止知识库.cmd --no-pause
```

## 完整安装教程

### 1. 克隆源码

选择一个普通本地目录，不建议放在 OneDrive 同步目录、网络盘、符号链接或 junction 中：

```powershell
Set-Location $env:USERPROFILE\Documents
git clone https://github.com/3230390742/personal-rag-public.git
Set-Location .\personal-rag-public
```

确认当前目录正确：

```powershell
git remote -v
git status --short --branch
```

远端地址应为 `https://github.com/3230390742/personal-rag-public.git`，分支应为 `main`。

### 2. 准备 Vault

Vault 必须是已经存在的普通目录。你可以使用仓库内的示例目录，也可以连接已有 Obsidian Vault。

新建一个空 Vault，并创建推荐目录：

```powershell
$vaultDirectories = @(
    '00_Inbox',
    '01_Sources',
    '02_Knowledge',
    '03_Topics',
    '04_Outputs',
    '05_Review',
    '06_Skills',
    '99_Attachments'
)

New-Item -ItemType Directory -Force .\vault | Out-Null
$vaultDirectories | ForEach-Object {
    New-Item -ItemType Directory -Force (Join-Path .\vault $_) | Out-Null
}
```

这些目录的推荐用途如下：

| 目录 | 用途 |
|---|---|
| `00_Inbox` | 临时资料和待处理内容 |
| `01_Sources` | 论文、网页、课程和其他原始来源 |
| `02_Knowledge` | 从来源提炼的知识卡片 |
| `03_Topics` | 研究主题、问题和长期项目 |
| `04_Outputs` | 报告草稿与完成稿 |
| `05_Review` | 日报、周报、复盘和归档 |
| `06_Skills` | 本地模板与工作流说明 |
| `99_Attachments` | PDF、图片、表格等附件 |

如果使用已有 Vault，后面把 `RAG_VAULT_ROOT` 改成它的绝对路径即可。程序不会自动把公开仓库中的任何示例数据写入你的 Vault。

### 3. 配置 `.env`

先复制配置模板：

```powershell
Copy-Item .env.example .env
notepad .env
```

最小可用配置如下：

```dotenv
RAG_VAULT_ROOT=./vault
RAG_AI_PROFILE_ROOT=./.local-data/profiles/ai_research
RAG_PERSONAL_PROFILE_ROOT=./.local-data/profiles/personal_memory
RAG_AI_ACTIVITY_PROFILE_ROOT=./.local-data/profiles/ai_activity
RAG_REVIEW_RECEIPT=
RAG_HYBRID_SEARCH=false

RAG_LOCAL_LLM_ENABLED=false
RAG_LOCAL_LLM_BASE_URL=http://127.0.0.1:8080/v1
RAG_LOCAL_LLM_MODEL_NAME=local
RAG_LOCAL_LLM_FOR_PERSONAL=false
```

路径字段说明：

| 变量 | 基础安装是否必需 | 示例值 | 说明 |
|---|---|---|---|
| `RAG_VAULT_ROOT` | 是 | `./vault` | Markdown / Obsidian Vault 根目录，必须已存在 |
| `RAG_AI_PROFILE_ROOT` | 是 | `./.local-data/profiles/ai_research` | AI 研究索引，只能读取允许的研究目录 |
| `RAG_PERSONAL_PROFILE_ROOT` | 是 | `./.local-data/profiles/personal_memory` | 个人记忆索引，云端访问被禁止 |
| `RAG_AI_ACTIVITY_PROFILE_ROOT` | 是 | `./.local-data/profiles/ai_activity` | AI 活动索引，云端访问被禁止 |
| `RAG_REVIEW_RECEIPT` | 否 | 留空 | 只有构建经过审核的个人记忆索引时才需要 |
| `RAG_HYBRID_SEARCH` | 否 | `false` | 是否启用混合检索；首次安装建议保持关闭 |

三个 profile 目录必须位于 Vault 之外，也不能彼此嵌套。默认的 `vault/` 与 `.local-data/` 是同级目录，满足隔离要求。

如果使用绝对路径，推荐使用正斜杠并在含空格时加引号：

```dotenv
RAG_VAULT_ROOT="D:/Documents/My Obsidian Vault"
RAG_AI_PROFILE_ROOT="D:/PersonalRagData/profiles/ai_research"
RAG_PERSONAL_PROFILE_ROOT="D:/PersonalRagData/profiles/personal_memory"
RAG_AI_ACTIVITY_PROFILE_ROOT="D:/PersonalRagData/profiles/ai_activity"
```

确认真实配置不会被 Git 提交：

```powershell
git check-ignore .env
```

正常情况下会输出 `.env`。不要把真实 API Key 写进 `.env.example`、README、脚本或提交记录。

### 4. 安装 Python 依赖

推荐使用 Python 3.12：

```powershell
uv sync --python 3.12 --extra dev
```

这会在仓库根目录创建 `.venv/` 并安装项目依赖。首次安装可能需要较长时间，因为依赖中包含 PyTorch、sentence-transformers 和文档解析组件。

验证环境：

```powershell
.\.venv\Scripts\python.exe --version
uv run personal-rag --help
```

如果只使用浏览器版，不需要安装 `desktop` 额外依赖。需要自行构建桌面程序时再执行：

```powershell
uv sync --python 3.12 --extra dev --extra desktop
```

### 5. 初始化 AI 研究索引

先把 Markdown 笔记放入 Vault 的研究目录，例如：

```text
vault/
├── 01_Sources/
│   └── 示例论文.md
├── 02_Knowledge/
│   └── 示例知识卡.md
├── 03_Topics/
│   └── AI/
└── 04_Outputs/
    └── 报告/
```

然后构建 `ai_research` 索引：

```powershell
uv run personal-rag index --profile ai_research
```

第一次运行会下载 embedding 模型；下载时间取决于网络。索引成功后检查状态：

```powershell
uv run personal-rag status --profile ai_research
```

输出中的 `state` 应为 `ready`。空 Vault 也可以创建一个 0 文档的有效索引。

全新公开部署中，`personal_memory` 和 `ai_activity` 显示 `empty` 是正常现象，不影响打开网页。个人记忆索引必须使用经过完整审核且与文件树绑定的 `RAG_REVIEW_RECEIPT`；不要伪造收据，也不要把未审核聊天直接放进个人记忆索引。

### 6. 启动网页应用

推荐直接双击根目录的 `启动知识库.cmd`，或在 PowerShell 中执行：

```powershell
.\启动知识库.cmd
```

启动器会依次完成以下工作：

1. 验证 `.venv`、脚本和目录是否存在；
2. 检查可用内存、commit headroom 和竞争负载；
3. 检查前端源码与依赖指纹；
4. 必要时自动执行 `npm ci` 和 Vite build；
5. 在 `127.0.0.1:8010` 前台启动 FastAPI；
6. 状态接口可用后自动打开默认浏览器。

服务只监听本机回环地址，不会直接暴露到局域网或公网。启动窗口必须保持打开。

### 7. 验证运行状态

另开一个 PowerShell，执行：

```powershell
Invoke-RestMethod http://127.0.0.1:8010/api/health
$status = Invoke-RestMethod http://127.0.0.1:8010/api/status
$status.version
$status.profiles | Format-List
```

判断是否正常：

- `/api/health` 请求不报错；
- `/api/status` 返回版本号；
- `ai_research.state` 在完成索引后为 `ready`；
- `personal_memory.cloud_allowed` 必须为 `false`；
- `ai_activity.cloud_allowed` 必须为 `false`。

### 8. 停止应用

在启动窗口按 `Ctrl+C`，或者另开 PowerShell 执行：

```powershell
.\停止知识库.cmd --no-pause
```

确认端口已经释放：

```powershell
Get-NetTCPConnection -LocalPort 8010 -State Listen -ErrorAction SilentlyContinue
```

没有输出表示服务已经停止。

## 配置模型供应商

应用无需 API Key 也能建立索引和进行本地检索，但云端回答生成需要至少一个模型供应商。

可以启动应用后在“配置中心”设置供应商，也可以把 Key 写入被 Git 忽略的 `.env`：

```dotenv
DEEPSEEK_API_KEY=your-key-here
OPENAI_API_KEY=your-key-here
ANTHROPIC_API_KEY=your-key-here
```

只填写实际使用的供应商。更换 `.env` 后停止并重新启动应用。不要在 Issue、截图、日志或终端共享内容中暴露 Key。

## 日常使用与同步

把新笔记加入 Vault 后，可以执行：

```powershell
.\同步知识库.cmd
```

如果服务正在运行，该脚本会先停止服务，更新 `ai_research` 索引，再恢复网页应用。

根目录另外两个同步入口属于进阶功能：

| 脚本 | 作用 | 注意事项 |
|---|---|---|
| `同步AI对话与任务.cmd` | 导入 AI 活动并提取任务 | 会写入配置好的 Vault；使用前先检查脚本参数和数据来源 |
| `同步AI日报.cmd` | 预览最近 24 小时的 AI 日报同步 | 当前入口为 dry-run 预览，不写入业务数据 |

## 使用本地模型（可选）

本地模型不是基础安装的必需项。当前辅助脚本面向 `llama-server.exe` 和 GGUF 模型，需要自行准备程序与模型文件。

在 `.env` 中配置：

```dotenv
RAG_LOCAL_LLM_ENABLED=true
RAG_LOCAL_LLM_SERVER_PATH="D:/Tools/llama.cpp/llama-server.exe"
RAG_LOCAL_LLM_MODEL_PATH="D:/Models/your-model.gguf"
RAG_LOCAL_LLM_BASE_URL=http://127.0.0.1:8080/v1
RAG_LOCAL_LLM_MODEL_NAME=your-local-model
RAG_LOCAL_LLM_FOR_PERSONAL=false
RAG_LOCAL_LLM_CHAT_TEMPLATE=
```

启动本地模型服务：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\start_local_llm_server.ps1
.\启动知识库.cmd
```

停止时执行：

```powershell
.\停止知识库.cmd --no-pause
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\stop_local_llm.ps1
```

除非你明确完成了本地个人记忆安全评估，否则保持 `RAG_LOCAL_LLM_FOR_PERSONAL=false`。

## 更新源码

更新前先停止应用，然后执行：

```powershell
git pull --ff-only
uv sync --python 3.12 --extra dev
.\启动知识库.cmd
```

启动器会比较前端输入指纹；源码变化时自动重新安装必要的 Node 依赖并构建前端。

## 常见问题

| 现象或错误码 | 原因 | 处理方法 |
|---|---|---|
| `git`、`uv`、`node` 或 `npm` 无法识别 | 未安装或 `PATH` 尚未刷新 | 重新打开 PowerShell，必要时重新登录 Windows |
| `test vault root must be an existing plain directory` | `RAG_VAULT_ROOT` 不存在或不是普通目录 | 创建目录，避免使用符号链接、junction 或异常挂载点 |
| `vault and profile roots must be physically isolated` | Vault 与 profile 路径重叠 | 把三个 profile 移到 Vault 外，并确保彼此不嵌套 |
| `web_launcher_directory_missing` | `.venv` 或必要目录不存在 | 在仓库根目录重新执行 `uv sync --python 3.12 --extra dev` |
| `web_launcher_resource_gate_blocked` | 可用内存或 commit headroom 不足 | 关闭重负载程序，启用系统管理分页文件后重试 |
| `web_launcher_competing_workload` | 检测到其他 Python、测试、模型、构建或编码负载 | 等其他任务结束后再启动，避免并行运行重负载 |
| `web_launcher_port_in_use` | 8010 被其他程序占用 | 运行 `Get-NetTCPConnection -LocalPort 8010 -State Listen`，关闭对应程序 |
| `web_build_tool_missing` | Node.js/npm 未安装或不在 `PATH` | 安装 Node.js 20+，重新打开 PowerShell |
| `web_dependency_install_failed` | npm 下载失败或依赖不完整 | 检查网络，然后运行 `npm --prefix web ci` 查看完整错误 |
| `web_build_failed` | React/Vite 构建失败 | 运行 `npm --prefix web run build` 查看具体错误 |
| `web_launcher_health_timeout` | 服务 120 秒内未返回有效状态 | 检查启动窗口错误、`.env` 路径和 8010 端口，再运行 profile status 命令 |
| embedding/reranker 模型下载失败 | 无法访问模型源或缓存损坏 | 检查网络、代理和 Hugging Face 可用性，不要把模型文件提交到 Git |
| 页面能打开但不能生成回答 | 没有可用的模型供应商 Key | 在配置中心或 `.env` 配置供应商，并重启应用 |
| `personal_memory` 为 `empty` | 尚未提供审核收据 | 基础部署可保持为空；不要绕过审核边界 |

查看三个 profile 的只读状态：

```powershell
uv run personal-rag status --profile ai_research
uv run personal-rag status --profile personal_memory
uv run personal-rag status --profile ai_activity
```

## 开发与检查

前端测试和构建：

```powershell
npm --prefix web ci
npm --prefix web test
npm --prefix web run build
```

Python 静态检查：

```powershell
uv run ruff check .
```

启动器兼容测试：

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File .\scripts\tests\start_personal_rag_web.tests.ps1
```

DSH 插件测试：

```powershell
npm --prefix dsh-plugin test
```

## 构建桌面程序（可选）

公开仓库不提供预编译 EXE。需要自行构建时，先确认满足资源门槛并安装桌面额外依赖：

```powershell
uv sync --python 3.12 --extra dev --extra desktop
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build_desktop_app.ps1
```

构建输出位于 `dist/PersonalKnowledgeBase/`。构建 Windows 安装器还需要 Inno Setup 6 或 7：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build_windows_installer.ps1
```

安装器输出位于 `dist/installer/`。源码可见不等于该构建已经通过你的机器、Vault 和模型配置验收。

## 隐私边界

本仓库是从私有开发仓库生成的脱敏源码快照，不包含：

- Obsidian Vault 笔记、来源、知识卡片、日报、报告或附件；
- 私人聊天、个人记忆、说话风格画像、会话数据库或索引；
- API Key、Token、密码、模型文件、运行日志或安装产物；
- 私有仓库提交历史、项目记忆、恢复记录或本机路径。

`.env`、`vault/`、`.local-data/`、`data/`、模型、数据库和日志默认被 `.gitignore` 排除。更多信息见 [PRIVACY.md](./PRIVACY.md)。

## 源码目录

- `src/personal_rag/`：Python 后端、CLI、检索、报告与桌面运行时；
- `web/`：React/Vite 前端及前端测试；
- `scripts/`：Windows 构建、启动、停止和同步脚本；
- `installer/`：Inno Setup 安装器定义；
- `dsh-plugin/`：本地 DeepSeek Harness 插件。

## 发布说明

公开仓库不继承私有开发仓库的 Git 历史，也不包含二进制安装包。请把它视为可审计、可自行部署的源码版本，而不是已经为所有机器提供支持的稳定发行版。
