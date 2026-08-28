# dsh-personal-knowledge-base

把本机个人 RAG 知识库接到 DeepSeek Harness（dsh）的 Cordis 插件。智能体可以检索 `ai_research`，并阅读 Vault 里的研究笔记全文。个人记忆库不开放。

## 前提

1. 知识库已经在 `http://127.0.0.1:8010` 运行（双击 `启动知识库.cmd` 或桌面应用）。
2. 本机已安装 `dsh`，并使用 `web` profile。

## 安装

在任意目录执行：

```powershell
$pluginPath = (Resolve-Path .\dsh-plugin).Path
dsh plugin --profile web add "link:$pluginPath"
```

然后重启 `dsh web`。模型应能看到：

- `search_ai_knowledge`
- `read_vault_document`

卸载：

```powershell
dsh plugin --profile web remove dsh-personal-knowledge-base
```

具体子命令以当前 dsh 版本的 `dsh plugin --help` 为准。

## 默认配置

| 项 | 默认 |
|---|---|
| 知识库地址 | `http://127.0.0.1:8010` |
| Vault | 环境变量 `RAG_VAULT_ROOT`，否则用户文档目录下的 `PersonalKnowledgeBase` |
| Token | 环境变量 `PERSONAL_RAG_TOKEN`（没有则不发送） |

需要改地址或路径时，在该 profile 的 `cordis.patch.yml` 里给 `personal-knowledge-base` 行加 `config`。`baseUrl` 只允许本机回环。不要把 token 写进 patch。

## 测试

```powershell
npm --prefix dsh-plugin test
```

不启动 Python、不加载模型。
