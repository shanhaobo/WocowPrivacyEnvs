---
description: 版本号 build 计数规范与 Windows 桌面应用轻量便携构建偏好
---

# 项目工程约定

## 版本号规范
- 版本号最后一位表示 build 号，**必须从 `1` 开始**（例如 `1.0.1`、`2.0.1`），不得以 `.0` 作为初始版本号或新主/次版本的起始号。
- 每次新增构建/发版时递增最后一位，并同步更新仓库内所有版本声明文件（如 `package.json`、`package-lock.json`、`Cargo.toml`、`Cargo.lock`、`tauri.conf.json` 等）。

## Windows 桌面应用构建与体积控制
- 开发或优化 Windows 桌面工具时，优先采用 **Tauri v2 + Rust + 系统自带 Edge WebView2**，避免使用体积庞大的 Electron。
- Release 构建默认启用体积优化配置（`opt-level = "s"`、`lto = true`、`codegen-units = 1`、`panic = "abort"`、`strip = true`）。
- 优先输出**单个独立便携 `.exe`**（编译期内嵌运行所需脚本与资源，无额外外部依赖、无需安装包解压），将可执行文件体积控制在数 MB 级别。
