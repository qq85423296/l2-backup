# l2-backup

**L2云备份集中备份管理，本地存储+插件框架。**

> 当前状态：**local-fs-only 开源核心已完成净化导出与结构检查**。完整测试、前端 typecheck/生产构建及安装器检查必须在导出树另行执行；验证命令与边界见 [EXPORT-REPORT.json](EXPORT-REPORT.json)。这是一份源码核心，不是已签名生产发行版。

## 仓库范围

- `server/`：控制面、认证、任务与备份管理核心。
- `agent/`：备份执行核心、加密备份格式、离线恢复和 `local-fs` 本地/NAS 文件系统 Provider。
- `agent/src/plugins/`：通用插件契约、注册表、传输与直接 Provider 运行时框架。
- `admin-prototype/`：管理界面源码；名称保留用于与当前核心目录兼容。

本仓库不收录第三方云盘的协议实现、协议算法、专属测试、专属文档、账号数据或密钥。`local-fs` 是唯一内置且可调度的 Provider；其他存储类型必须通过签名、显式启用的外部插件加载，未安装对应能力时返回 `CAPABILITY_UNAVAILABLE`，不会回退到私有实现。

## 已验证范围与边界

- 通用签名插件包管理、外部插件运行时、核心更新、版本页面和本地 Agent 安装器均保留。
- 安装器固定写入 `AGENT_PROVIDER=local-fs`，不探测或读取本机云盘协议配置。
- 旧专用云盘授权与节点绑定入口不属于公开核心；通用外部插件授权契约保留。
- 完整排除路径、适配文件哈希和验证命令见 [EXPORT-REPORT.json](EXPORT-REPORT.json)。

开发环境为 Node.js 24 或更新版本。核心验证入口：

```bash
npm ci --prefix admin-prototype
npm test
```

CI 模板位于 [.github/workflows/core-tests.yml](.github/workflows/core-tests.yml)。当前验证还包括 `npm --prefix admin-prototype run build`、安装器 `bash -n`、零相对导入审计和干净树秘密扫描。

## 安全与贡献

- 不提交 `.env`、Token、Cookie、私钥、真实用户文件、运行数据库或测试截图。
- 安全报告流程见 [SECURITY.md](SECURITY.md)。
- 开发与开源边界见 [CONTRIBUTING.md](CONTRIBUTING.md) 和 [插件框架说明](docs/PLUGIN-FRAMEWORK.md)。

## 许可证

代码与文档采用 [Apache License 2.0](LICENSE)，署名与第三方说明见 [NOTICE](NOTICE)。
