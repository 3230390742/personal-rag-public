# Personal RAG

一个本地优先的个人 AI 学习与 RAG 知识库应用。后端使用 Python、FastAPI 和 Qdrant embedded，前端使用 React 与 Vite，并提供 Windows 桌面应用、安装器和本地 DSH 插件。

## 隐私边界

本仓库是从私有开发仓库生成的无历史源码快照，只包含程序源码和必要的构建配置，不包含：

- Obsidian Vault 笔记、来源、知识卡片、日报、报告或附件；
- 私人聊天、个人记忆、说话风格画像、会话数据库或索引；
- API Key、Token、密码、模型文件、运行日志或安装产物；
- 私有仓库的提交历史、项目记忆、恢复记录或本机路径。

运行数据默认被 `.gitignore` 排除。请始终把真实密钥放在本地 `.env` 或用户环境变量中。

## 目录

- `src/personal_rag/`：Python 后端、CLI、检索、报告与桌面运行时。
- `web/`：React/Vite 前端及前端测试。
- `scripts/`：Windows 构建、启动、停止和同步脚本。
- `installer/`：Inno Setup 安装器定义。
- `dsh-plugin/`：本地 DeepSeek Harness 插件。

## 本地启动

要求：Python 3.11 或 3.12、[uv](https://docs.astral.sh/uv/) 和 Node.js 20+。

```powershell
git clone https://github.com/3230390742/personal-rag-public.git
cd personal-rag-public
Copy-Item .env.example .env
uv sync --python 3.12 --extra dev --extra desktop
npm --prefix web install
npm --prefix web run build
uv run personal-rag serve --host 127.0.0.1 --port 8010
```

然后访问 `http://127.0.0.1:8010`。

Windows 用户完成上述环境安装后，也可以直接双击 `启动知识库.cmd`；需要停止时双击 `停止知识库.cmd`。

首次运行前请修改 `.env`，把 `RAG_VAULT_ROOT` 指向一个符合应用目录约定的本地 Obsidian Vault。索引与个人记忆 profile 必须位于 Vault 之外并保持物理隔离。

## 前端检查

```powershell
npm --prefix web test
npm --prefix web run build
```

DSH 插件测试：

```powershell
npm --prefix dsh-plugin test
```

## 发布说明

这个公开仓库不继承私有开发仓库的 Git 历史，也不包含二进制安装包。公开可见不等于已经发布稳定版本。
