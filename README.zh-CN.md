<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg" />
  <img src="docs/assets/logo-light.svg" alt="CatDroid" width="460" />
</picture>

<p><strong>在普通未 Root 的真机上，以真实零权限第三方应用（<code>untrusted_app</code>）视角动态探测 Android 应用攻击面——原生支持 CLI、Python SDK 与 AI Agent（MCP 2.0）。</strong></p>

[![CI](https://github.com/HeouDonkey/catdroid/actions/workflows/ci.yml/badge.svg)](https://github.com/HeouDonkey/catdroid/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](cli/pyproject.toml)
[![Android 10-17](https://img.shields.io/badge/Android-10--17%20(API%2029--37)-3DDC84.svg)](docs/SPEC.md)
[![MCP 2.0](https://img.shields.io/badge/MCP-2.0%20(16%20tools)-6f42c1.svg)](docs/MCP.md)

[English](README.md) · 简体中文 · [5 分钟上手](#5-分钟快速上手) · [CLI 命令手册](docs/QUICKSTART.md) · [MCP 接入指南](docs/MCP.md) · [二次开发与扩展](docs/EXTENDING.md)

</div>

---

## CatDroid 解决什么问题？

在日常做 Android 安全审计或 SRC 漏洞挖掘时，传统方式往往卡在“权限失真”或“环境太重”之间：

- **直接用 `adb shell` 验证容易误报。** `adb shell` 以高权限 `uid=2000` 运行，`am start` 或 `content query` 能调通的组件，在普通第三方应用（`untrusted_app`）里经常根本没有权限访问。
- **每次写 PoC 都开 Android Studio 编译 APK 太慢。** 只要改一下 `<queries>` 包可见性、权限组合、Deep Link 或组件属性，就得改配置、重新编译、签名、卸载重装。
- **传统工具很难兼顾现代非 Root 手机与 AI Agent。** Drozer 很难跟上 Android 11–17 的权限、包可见性和后台启动限制（BAL），而 Frida 通常需要 Root 或重打包注入。

**CatDroid 不需要 Root、不需要 Frida，也不依赖 Gradle。** 它用纯 Python 动态合成一个默认**零权限**的小巧探针 APK（Java Agent DEX <= 200 KB），完成 APK v2 签名并安装到未 Root 手机上，让每一次 IPC、Binder、ContentProvider、Socket 和内存 DEX 探测都**真实运行在第三方应用的 `untrusted_app` 沙箱里**；同时宿主机通过 ADB 提供 `surface` 攻击面分析、`logcat`/`avc` 观测和面向 AI Agent 的结构化 JSON 输出。

### 工具对比

| 核心能力 | CatDroid | `adb shell` | Drozer | Frida |
| --- | :---: | :---: | :---: | :---: |
| 支持未 Root 普通手机 | 支持 | 支持 | 部分支持 | 需 Root 或重打包 |
| 从真实 `untrusted_app` 零权限沙箱发起测试 | 支持 | 否 (`uid=2000`) | 部分支持 | Hook 目标进程 |
| 适配现代 Android 10–17 (API 29–37) | 支持 | 支持 | 偏旧系统 | 支持 |
| 秒级动态变形 Manifest/权限（无需 Gradle） | 支持（纯 Python） | 不适用 | 固定 Agent APK | 不适用 |
| 原生 AI Agent (MCP 2.0) + PoC 自动化录屏取证 | 支持（16 个工具） | 需手写脚本 | 不支持 | 需手写脚本 |

---

## 工作原理

```mermaid
flowchart LR
    Caller["安全研究员 / AI Agent<br/>CLI · Python SDK · MCP 2.0"] -->|"结构化命令与 JSON 输出"| Host["CatDroid 宿主机引擎<br/>AXML 变形 · ADB · 观测 · 录屏"]
    Host -->|"USB / ADB（BootstrapProvider + UID 校验的 LocalServerSocket）"| Probe["零权限探针 APK<br/>真实 untrusted_app 沙箱"]
    Probe -->|"Activity · Broadcast · Provider · Service · Binder · DEX"| Target["目标 App / 系统 Binder 服务"]
    Host -.->|"dumpsys · logcat · avc · screencap"| Target
```

所有攻击面探测都**在已安装的探针 App 进程内执行**，而 `dumpsys` / `logcat` / UI 观测留在宿主机 ADB 侧。因此 CatDroid 能严格区分两个状态：
- `ok`：工具自身通信与执行是否正常完成；
- `outcome`：Android 系统与目标应用返回的真实安全边界结果（`allowed`、`denied`、`target_exception`、`target_died`、`timeout`、`not_found`），并在权限拒绝时自动提取 `missing_permission`。

---

## 典型使用场景

### 1. Android 漏洞挖掘与 SRC / 合规审计
同时结合宿主机视角（`dumpsys` + 纯 Python AXML 解析）与零权限沙箱视角还原目标应用的真实导出面（`surface`、`vis deeplinks`），直接验证导出的 Activity、Broadcast、ContentProvider、Service、Binder 与 LocalSocket 是否存在越权暴露，拦截泄露的 `PendingIntent`（`sink` / `bait`），并一键生成 `sweep` / `diff` / `report` 审计报告（`evidence.json` + `report.md`）。

### 2. AI Agent 自主安全测试（MCP 2.0）
启动 `catdroid mcp` 即可向 Claude Code、Cursor、Codex 等 AI 工具暴露 **16 个正交、控制 Token 预算的 MCP 工具** 与 **3 个只读资源**（`catdroid://devices`、`catdroid://presets`、`catdroid://probes`）。AI 可以自主安装多身份探针（`--alias`）、对比不同权限组或工作空间（`--user`）的隔离差异，并在结束后自动卸载清理。

### 3. 免重编 APK 的内存 Java 探测（`dex run`）
只需编写一个普通 Java 类（支持 `Context, JSONObject` 或 `ProbeContext` 入口），宿主机自动用 `javac` + `d8` 编译并缓存，直接通过 `InMemoryDexClassLoader` 在探针进程内存执行；支持持久化会话 `--session` 以及清理后台线程（`catdroid dex reset --session s1 --clear-state --interrupt-all --json`）。

### 4. 一键自动化 PoC 录屏与取证（`catdroid demo`）
通过声明式 JSON 编排权限核验、拉起应用、输入/点击、等待文本、滑动与截图，一条 `catdroid demo run` 命令即可自动录制带触控轨迹的 MP4 演示视频，并输出逐帧截图、UI 树 XML、执行轨迹和 SHA-256 校验值。

---

## 5 分钟快速上手

### 环境要求

- **宿主机**：Linux 或 macOS，Python **3.11+**，推荐使用 [uv](https://docs.astral.sh/uv/)（或标准 `pip`）
- **手机与 ADB**：`adb`（Android platform-tools 34+），开启 USB 调试且已授权的 Android **10–17** 设备（无需 Root）
- **可选（仅使用 `dex run` 或重新编译 Java Agent 时需要）**：JDK 11+（`javac`）与 Android SDK `build-tools`（`d8`、`aidl`）及 `android.jar`

### 安装

```bash
git clone https://github.com/HeouDonkey/catdroid.git
cd catdroid/cli
uv sync
```

或使用 `pip` 安装：

```bash
pip install ./cli
# 或直接从 GitHub 安装：
pip install "git+https://github.com/HeouDonkey/catdroid.git#subdirectory=cli"
```

### 6 步完成一次真实探测

```bash
export CATDROID_SERIAL=<你的设备序列号>   # 只连接了一台设备时可省略

# 1. 检查宿主机工具链与设备就绪状态
uv run catdroid doctor --json

# 2. 动态合成、签名并安装一个默认零权限探针
uv run catdroid spawn --alias hunt1 --json

# 3. 测绘目标 App 导出面（叠加 dumpsys、AXML 清单和零权限沙箱可见性）
uv run catdroid surface com.target.app --json

# 4. 以零权限应用身份查询目标 ContentProvider 并同步观测目标进程日志
uv run catdroid provider query content://com.target.provider/secret --observe --observe-pkg com.target.app --json

# 5. 执行有预算限制的自动化面扫描或生成取证报告
uv run catdroid sweep com.target.app --limit 30 --json

# 6. 测试完成后务必卸载清理探针
uv run catdroid despawn --alias hunt1 --json
```

### 返回结果示例

加上 `--json` 后，所有命令都会返回统一的信封格式。即使遇到系统权限拦截，命令本身也保持 `ok: true`，真正的安全判定体现在 `outcome` 中：

```json
// 存在越权暴露：零权限探针直接读取到了 Provider 数据
{
  "ok": true,
  "outcome": "allowed",
  "data": {
    "row_count": 3,
    "rows": [{"id": 1, "token": "eyJhbGci..."}]
  },
  "error": null
}
```

```json
// 防护正常：Android 系统拦截了零权限探针，并提取出缺失权限名
{
  "ok": true,
  "outcome": "denied",
  "data": {
    "missing_permission": "com.target.permission.READ_SECRETS"
  },
  "error": {
    "code": "ERR_PROVIDER_PERMISSION",
    "message": "SecurityException reading content://com.target.provider/secret"
  }
}
```

> 想按任务场景速查所有 CLI 命令与参数？请阅读 **[CLI 命令手册（`docs/QUICKSTART.md`）](docs/QUICKSTART.md)**。

---

## Python SDK 与 MCP 2.0 接入

### Python SDK

```python
from catdroid import CatDroidSession, ManifestSpec

session = CatDroidSession(alias="hunt1", pkg="dev.catdroid.demo")
spec = ManifestSpec(package_name="dev.catdroid.demo", target_sdk=35)
try:
    session.spawn(spec, alias="hunt1", install_timeout=60.0)
    print(session.env()["data"]["selinux_context"])
    print(session.surface("com.target.app")["data"]["resolver_components"])
finally:
    session.despawn(alias="hunt1", pkg="dev.catdroid.demo")
```

运行完整示例：`python examples/sdk_quickstart.py [serial] [target_package]`。

### MCP 2.0 服务配置

在任意支持 MCP 的 AI 客户端中添加配置（`stdout` 严格保留给 JSON-RPC 协议）：

```json
{
  "mcpServers": {
    "catdroid": {
      "command": "catdroid",
      "args": ["mcp"]
    }
  }
}
```

全部 **16 个 MCP 工具** 与 **3 个只读资源** 的详细说明见 **[`docs/MCP.md`](docs/MCP.md)**。

---

## 文档导航

| 文档 | 内容说明 |
| --- | --- |
| [**CLI 命令手册（`docs/QUICKSTART.md`）**](docs/QUICKSTART.md) | 按测试流程整理的完整命令行参考：设备/锁屏、权限、攻击面测绘、IPC/Binder、内存 DEX、UI 自动化、Demo 录屏、Sweep/Diff/Report |
| [**MCP 接入指南（`docs/MCP.md`）**](docs/MCP.md) | AI 客户端配置、16 个工具与 3 个资源总表、`batch` 复用连接与 Token 裁剪机制 |
| [**扩展与二次开发（`docs/EXTENDING.md`）**](docs/EXTENDING.md) | 分层架构 DAG、`@register_demo_op` 扩展 Demo 步骤、新增 ADB 服务/SDK Mixin/CLI & MCP 工具、重新构建 Java Agent |
| [**技术架构规范（`docs/SPEC.md`）**](docs/SPEC.md) | 纯 Python 二进制 AXML 合成/解析、UID 门禁 NDJSON 协议、BAL 跳板与 `HiddenApiBypass` 机制 |
| [**Agent 审计手册（`skills/catdroid/SKILL.md`）**](skills/catdroid/SKILL.md) | 面向 AI Agent 的标准狩猎闭环、结果语义、Parcel 类型速记与 DEX 模板 |
| [**示例代码（`examples/`）**](examples) | `dex run` Java 示例、`sdk_quickstart.py` 以及声明式 [`demo_scenario.json`](examples/demo_scenario.json) |
| [**贡献指南（`CONTRIBUTING.md`）**](CONTRIBUTING.md) | 本地开发环境、架构不变量、回归测试与 PR 检查清单 |
| [**安全声明（`SECURITY.md`）**](SECURITY.md) | 合法授权测试边界、可复现 DEX 构建验证与漏洞披露方式 |
| [**更新日志（`CHANGELOG.md`）**](CHANGELOG.md) | 版本发布记录与最近改进 |

---

## 合规与开源协议

- **仅限经明确授权的安全测试。** CatDroid 会在目标手机上安装真实的探针 APK；请仅在自有设备或已获授权的设备上进行测试，优先保持 `targetSdk >= 30`，不同项目建议使用独立 `--alias`，并在测试结束后务必运行 `catdroid despawn` 清理现场。
- 受控自动确认（`catdroid ui confirm` / `--auto-confirm`）仅点击安全的安装或权限确认按钮，一旦识别到密码/PIN/账号验证弹窗会立即中止并报错（`ERR_INSTALL_REQUIRES_AUTH`）。
- 基于 [MIT 协议](LICENSE) 开源。
