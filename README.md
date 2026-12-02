# AdSDK Agent

[![CI](https://github.com/Felixz6/ADSDK-Agent/actions/workflows/ci.yml/badge.svg)](https://github.com/Felixz6/ADSDK-Agent/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.12+-3776AB.svg)](pyproject.toml)
[![Node.js](https://img.shields.io/badge/Node.js-20+-339933.svg)](web/package.json)
[![React](https://img.shields.io/badge/React-18-61DAFB.svg)](web/package.json)

> **面向 Android APK 的本地隐私合规审计与取证分析平台。**  
> 坚持“隐私审计留在本机”与“证据先于叙述”，提供 APK 静态清单提取、动态行为拦截、网络流量观测、单调时钟 Consent 阶段划分、确定性证据关联、隐私风险发现与受控 AI 辅助研判。

[快速开始](#快速开始) · [核心特性](#核心功能详解) · [架构与页面](#系统架构与页面全景) · [配置参考](#核心配置项参考) · [输出产物](#输出产物说明) · [测试与质量](#测试与代码质量) · [平台支持](#平台支持矩阵与已知限制)

![AdSDK Agent Web 控制台](./docs/screenshots/01-home.png)

> [!IMPORTANT]
> **合规使用与职责边界声明**
>
> 1. 本项目仅用于**已获得合法授权**的 APK 测试、隐私合规审计与安全性研究，严禁用于未授权目标。
> 2. **事实由确定性工具产生**：所有计数、敏感行为拦截、网络请求与规则判定均由本地沙箱与确定性引擎生成。AI 仅在用户显式启用后，负责受白名单约束的工具编排与报告叙述润色，不得虚构证据或推翻技术事实。

---

## 核心设计哲学

- **隐私审计，留在本机**：所有 APK 解包、Frida 动态插桩、网络流量抓取与证据关联均在本地闭环完成，原始文件与真实敏感标识绝不上云。
- **证据先于叙述**：确定性规则引擎给出客观技术事实、疑似风险与证据缺口；模型不能修改其中的计数、风险分值或证据引用。
- **同意，用时间划分**：采用单调时钟（Monotonic Clock）精确界定“同意前”（`pre_consent`）、“同意后”（`post_consent`）与“时间不明”（`unknown`），不依赖不可靠的界面文案顺序进行主观猜测。
- **看见请求，不留下秘密**：严格执行网络流量最小化与 Zero-Leak 脱敏机制，仅记录主机与路径形态，绝不保存 Cookie、认证头或请求/响应正文。
- **未观察到，不是安全；时间接近，不是因果**：观察窗口内零请求不代表应用不会联网；行为与请求的关联仅表达“时间接近”，不妄断因果关系。
- **真机安全信封**：操作设备前必须经过确认门（Confirmation Gate），具备设备排他租约、资源所有权跟踪、Consent 人工检查点、`try/finally` 强制清理与代理自动恢复。

---

## 快速开始

### 1. 环境准备

确保本机已安装以下工具并加入系统 `PATH`：

- **Python** 3.12+
- **Node.js** 20+ 与 npm
- **Android SDK Platform-Tools**（`adb`，动态分析需要）
- **apktool** 2.9+ 与 **JRE** 17+（静态解包需要）

验证工具可用：

```bash
python --version
node -v
adb version
apktool --version
```

### 2. 获取代码与安装依赖

**Windows (PowerShell)**

```powershell
git clone https://github.com/Felixz6/ADSDK-Agent.git
cd ADSDK-Agent

py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

Copy-Item .env.example .env
npm --prefix web install
```

**Linux / macOS (Bash)**

```bash
git clone https://github.com/Felixz6/ADSDK-Agent.git
cd ADSDK-Agent

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

cp .env.example .env
npm --prefix web install
```

> [!CAUTION]
> 部署使用前，请务必在根目录 `.env` 文件中修改 `REDACTION_HMAC_KEY`，替换为一个随机强密钥字符串，以保证脱敏哈希的私密性。

### 3. 一键启动与停止

**Windows**

```powershell
# 启动（批处理或 PowerShell 均可）
.\start-adsdk-agent.bat
# 或
.\start-adsdk-agent.ps1

# 停止
.\stop-adsdk-agent.bat
```

**Linux / macOS**

```bash
# 启动
./start.sh

# 停止
./stop.sh
```

启动脚本会自动检测环境、拉起 FastAPI 后端（`8000`）与 Vite 前端（`5173`），就绪后访问：

- **Web 审计控制台**：[http://127.0.0.1:5173](http://127.0.0.1:5173)
- **后端 API 服务**：[http://127.0.0.1:8000](http://127.0.0.1:8000)
- **交互式 API 文档 (Swagger)**：[http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

### 4. 手动调试模式

若需独立调试前后端：

```bash
# 终端 1：启动后端（先激活虚拟环境）
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# 终端 2：启动前端
npm --prefix web run dev
```

---

## 核心功能详解

### 1. 任务中心与多格式报告
- **持久化任务体系**：任务由后台线程池异步执行，状态、进度与取证步骤持久化存储于 SQLite（`output/state/adsdk-agent.db`），概览页通过全量聚合接口 `GET /tasks/stats` 展示真实态势。
- **实时通信与自愈**：通过 WebSocket 实时订阅任务推进；网络中断时前端自动降级为 HTTP 轮询，重连后恢复推送。
- **全生命周期管控**：支持排队中/运行中任务的安全取消（带 `finally` 资源清理）、失败重试与任务删除；结果页支持通过 `?task_id=` 持久化分享与刷新复现。
- **合规报告导出**：一键导出结构化 JSON 数据、Markdown 归档文档与自包含样式的独立 HTML 报告。

### 2. 静态分析与解包缓存
- **APK 快照防护**：限制 APK 仅能从白名单目录读取（默认 `samples/`），执行路径穿越防御与 ZIP 结构校验，任务创建时生成原子快照并按 SHA-256 复核。
- **解包性能优化**：基于 SHA-256 建立解包缓存（`output/cache/static-unpack/<SHA256>/`），避免重复调用 apktool。
- **深度配置审计**：解析 `AndroidManifest.xml`、包信息、四级敏感权限分类（普通/危险/签名/系统）、组件导出安全性，并匹配商业广告、统计分析、推送定位等第三方 SDK 指纹。

### 3. 动态行为取证与 Frida 17 可靠性
- **Frida 17 离线适配**：针对 Frida 17 不再内置 Java Bridge 的机制，预编译离线 `frida-java-bridge` Agent，运行时不依赖外网拉取依赖。
- **三级 Hook 策略**：
  - `strict`（严格）：强制 `spawn_suspended` 冷启动注入，失败即止。
  - `balanced`（平衡，默认推荐）：优先启动前 Hook，遇到兼容性异常时安全降级为 `launch_then_attach`。
  - `attach_only`（仅附加）：仅附加已运行进程，适合排查热运行期 API 调用。
- **A/B/C/D 证据等级与兼容性识别**：自动输出证据质量评级；针对 x86_64 模拟器运行 ARM64 翻译时的指令冲突，自动标记 `native_bridge_compatibility_suspected`；外部预启动的 `frida-server` 归属宿主环境，任务结束时不盲目终止。

### 4. 网络流量捕获与 Zero-Leak 隐私保护
- **独立代理沙箱**：每个任务分配独立 `MitmSession` 与端口租约（默认 `8080~8090`），采集结束自动释放并恢复设备代理。
- **网络状态明确分级**：严格区分 `collector_failed`（采集器未就绪）、`collector_success_zero_requests`（就绪但零请求）与 `collector_success_requests_observed`（观测到外发请求）。
- **Zero-Leak 隐私脱敏**：绝不持久化 Authorization 头、Cookie 或请求/响应正文，Query 参数值默认脱敏。

### 5. 单调时钟 Consent 检查点
- **单调时钟硬判定**：
  ```text
  事件发生时戳 < 同意检查点时戳  ──> pre_consent  (同意前违规调用，高风险)
  事件发生时戳 >= 同意检查点时戳 ──> post_consent (同意后正常调用)
  时钟数据缺失或无效             ──> unknown      (时间不明，规则记为未评估)
  ```
- **人工干预检查点**：任务到达预设阶段后向控制台发出通知，由审计员在设备上手动操作并回传结论（`confirmed` / `not_found` / `skipped`），超时绝不自动伪造 `confirmed`。

### 6. 证据关联引擎与隐私发现分类
- **时间接近关联 (`correlation-v1`)**：在默认 2500ms 窗口内将敏感 API 调用与就近外发请求关联，仅表达时间接近而非确定因果。
- **隐私发现三态模型 (`privacy-findings-v2`)**：严格区分 `observed`（技术事实）、`suspected`（疑似风险）与 `evidence_gap`（证据缺口）。

### 7. 受控 AI 辅助研判与安全信封
- **白名单工具与两阶段调用**：模型仅可调用本地白名单注册工具，分规划阶段与报告阶段受控运行，禁止执行任意系统命令。
- **Evidence Digest 语义压缩**：仅向模型注入结构稳定的 `evidence-digest-v1` 摘要，节约 Token 并防御 Prompt 注入。
- **硬件级本地密钥安全**：Windows 平台采用系统级 **DPAPI** 加密保存 API Key（`output/config/ai-secret.bin`），前端永不回传 Key 原文。
- **OpenAI 兼容接口**：兼容主流 OpenAI-Compatible 服务，内置 DeepSeek Profile 模式，具备 JSON 骨架硬约束与确定性回退能力。

---

## 系统架构与页面全景

### 系统架构

![系统架构与技术栈](./docs/architecture.svg)

### 典型审计流程

![典型审计流程](./docs/audit-flow.svg)

### 前端页面全景

| 页面 | 访问路径 | 核心功能与审计职责 |
| :--- | :--- | :--- |
| **产品首页** | `/` | 产品愿景、01~05 取证流水线、规格说明与 Hero 交互演示 |
| **概览仪表盘** | `/dashboard` | 基于全量统计接口的任务态势、风险分布、快捷入口与最近活动 |
| **新建分析** | `/analysis/new` | 静态 / 动态 / AI 编排三种分析提交、APK 校验、设备选择与参数配置 |
| **任务中心** | `/tasks` | 持久化任务列表、多维状态/类型筛选、分页搜索与操作管控 |
| **任务详情** | `/tasks/:id` | 实时取证步骤链、Consent 检查点交互、日志流与产物下载 |
| **静态分析** | `/static` | APK 清单、组件与导出服务审计、危险权限与 SDK 指纹 |
| **动态分析** | `/dynamic` | Frida 分层诊断、A/B/C/D 证据质量、单调时钟行为轴 |
| **网络外发** | `/traffic` | mitmproxy 会话、Zero-Leak 脱敏请求抽屉与主机统计 |
| **版本对比** | `/comparisons` | 新旧版本 APK 权限、SDK、敏感行为与风险差异横向比对 |
| **报告中心** | `/reports` | 规则判定卡片、隐私发现、证据关联、AI 研判与多格式导出 |
| **环境检测** | `/environment` | ADB、Frida 运行时、mitmdump 与后端连接四态就绪检查 |
| **系统设置** | `/settings` | AI Provider 配置、本地加密密钥管理与预算限制 |

### 技术栈一览

| 层次 | 技术选型 | 说明 |
| :--- | :--- | :--- |
| **前端框架** | React 18、TypeScript、Vite 6 | 强类型组件化与路由懒加载，OpenAPI 自动生成类型契约 |
| **样式与交互** | Tailwind CSS、Framer Motion | CSS Tokens 明暗主题体系、单行胶囊顶栏与流畅微交互 |
| **状态与请求** | TanStack Query v5、Zustand | 服务端缓存、自愈轮询、主题偏好与活跃分析状态管理 |
| **前端质量** | Vitest、Testing Library、MSW、ESLint | 单元与页面测试覆盖、空态/错误边界校验与静态检查 |
| **后端核心** | Python 3.12+、FastAPI、Pydantic v2 | 模块化异步 API，严格输入校验与强类型响应模型 |
| **底层工具链** | apktool、ADB、Frida 17、mitmproxy | 离线静态解包、设备交互、底层 API Hook 与受控流量镜像 |
| **数据与安全** | SQLite (WAL 模式)、Windows DPAPI | 单机任务持久化、硬件级本地密钥加密与 HMAC 脱敏 |
| **后端质量** | pytest、httpx、Ruff、Mypy | 单元测试、代码规范/格式门禁与静态类型检查 |

---

## 核心配置项参考

全部配置项均可在根目录 `.env` 中定制，详见 [`.env.example`](.env.example)：

### 采集与检测参数

| 配置项 | 默认值 | 作用说明 |
| :--- | :--- | :--- |
| `APK_ALLOWED_ROOTS` | `samples` | 允许审计的 APK 存放根目录，杜绝越权读取 |
| `APK_MAX_SIZE_MB` | `1024` | 允许分析的 APK 文件体积上限（MB） |
| `REDACTION_HMAC_KEY` | *(开发占位密钥)* | 敏感数据 HMAC 脱敏计算密钥（生产必须修改） |
| `FRIDA_READY_TIMEOUT_SECONDS` | `15` | Frida 探针注入并就绪的等待超时（秒） |
| `FRIDA_SPAWN_STABILITY_SECONDS` | `3` | 进程恢复（resume）后的稳定观察窗口（秒） |
| `MITM_PORT_START / END` | `8080 / 8090` | mitmproxy 动态代理端口分配池 |
| `EVIDENCE_CORRELATION_WINDOW_MS` | `2500` | 行为与请求关联的默认时间窗口大小（毫秒） |

### AI 编排参数

| 配置项 | 默认值 | 作用说明 |
| :--- | :--- | :--- |
| `AI_ENABLED` | `false` | AI 编排研判总开关（默认关闭） |
| `AI_PROVIDER_PROFILE` | `auto` | 供应商模式：`auto` / `generic_openai` / `deepseek` |
| `AI_BASE_URL` | *(空)* | OpenAI-Compatible API 基础接入点 |
| `AI_MODEL` | *(空)* | 调用的大语言模型名称 |
| `AI_MAX_ROUNDS` | `2` | 单次任务允许的大模型交互轮数上限 |
| `AI_MAX_INPUT_TOKENS` | `6000` | 单次调用允许输入的最大 Token 预算 |
| `AI_MAX_OUTPUT_TOKENS` | `1800` | 单次调用输出的最大 Token 预算 |
| `AI_CACHE_ENABLED` | `true` | 是否对完全一致的 Evidence Digest 启用缓存 |

---

## 输出产物说明

每次任务运行都会在 `output/runs/<run_id>/` 下生成自包含的证据与报告归档：

```text
output/runs/<run_id>/
├── input/app.apk                 # 审计目标 APK 快照备份
├── unpacked/                     # apktool 静态解包内容
├── hook.log                      # Frida 探针运行日志
├── events.json                   # 结构化敏感 API 调用事件列表
├── traffic/
│   ├── flows.mitm                # mitmproxy 二进制流量快照
│   ├── requests.jsonl            # 已脱敏的 HTTP 请求记录行
│   └── mitm.stderr.log           # 抓包服务日志
├── traffic_summary.json          # 流量采集统计摘要
├── correlations.json             # 行为—流量证据关联集 (correlation-v1)
├── privacy-findings.json         # 隐私发现清单 (privacy-findings-v2)
├── ai-plan.json                  # AI 规划生成的步骤 DAG (若启用 AI)
├── evidence-digest.json          # 传入模型的紧凑型证据摘要
├── ai-report.json                # AI 生成的合规研判与叙述
├── report.json                   # 综合合规审计全量数据快照
├── report.md                     # Markdown 格式审计报告
└── report.html                   # 自包含样式的独立 HTML 报告
```

---

## 测试与代码质量

项目在 CI（[`.github/workflows/ci.yml`](.github/workflows/ci.yml)）中强制校验前后端测试、类型、代码风格及 OpenAPI 类型契约一致性：

```bash
# 后端：风格检查、类型检查与全量测试
ruff check app tests scripts
ruff format --check app tests scripts
mypy
pytest -q

# OpenAPI 契约同步（修改后端 API 模型后执行）
python scripts/export_openapi.py
npm --prefix web run gen:api

# 前端：代码检查、类型检查、单元测试与生产构建
npm --prefix web run lint
npm --prefix web run typecheck
npm --prefix web test
npm --prefix web run build
```

---

## 平台支持矩阵与已知限制

### 支持矩阵

| 宿主/设备环境 | 支持等级 | 说明与建议 |
| :--- | :--- | :--- |
| **Windows 11 / 10** | Tier 1 (全功能) | 原生支持一键脚本与 Windows DPAPI (`CryptProtectData`) 绑定当前用户的本地密钥加密 |
| **Linux (Ubuntu 22.04+)** | Tier 1 (全功能) | 提供 `start.sh` / `stop.sh`；AI 密钥推荐通过 `AI_API_KEY` 注入，本地存储自动使用 `ADSDK_SEC1` 加盐保护 |
| **macOS (Apple Silicon / Intel)** | Tier 2 (可用) | 支持静态分析与流量审计；动态真机需配置 ADB 与对应架构 Frida Server |
| **物理真机 (Rooted Android 9~14)** | Tier 1 (推荐) | 取证真实性最高，支持全部 ARM64/ARMv7 目标 API 插桩与硬件标识读取 |
| **MuMu 模拟器 12 (Android 12 x86_64)** | Tier 1 (已深度适配) | 支持基于 `10.0.2.2` 的宿主代理直连与 Native Bridge 指令集兼容自愈 |
| **非 Root 原生设备** | Tier 3 (受限) | 仅支持静态分析与受限的代理流量抓取，不支持 Frida 注入 |

### 已知限制与运行提示

1. **Frida Agent 编译产物 (`app/frida_hooks/agent.compiled.js`)**：该产物不纳入 Git 版本控制。启动脚本会在缺失时自动构建；手动构建可执行 `npm --prefix scripts/frida-agent ci && python scripts/build_frida_agent.py`。
2. **Native Bridge (libndk_translation / houdini) 兼容性**：在 x86_64 模拟器运行纯 ARM64 APK 时，底层翻译器可能与 Frida GumJS 冲突，系统已内置 `native_bridge_compatibility_suspected` 识别与 `balanced` 降级策略。
3. **证书 Pinning 应对边界**：内置 `ssl_unpinning.js` 覆盖主流 OkHttp、TrustManager 与 WebView；面对自定义 BoringSSL 或强混淆商业壳时可能出现零请求，系统会如实记录 `collector_success_zero_requests` 与证据缺口。

---

## 目录结构索引

<details>
<summary>点击展开完整仓库目录结构</summary>

```text
adsdk-agent/
├── app/                          # 后端核心应用模块
│   ├── ai/                       # AI 编排器 (Planner, Executor, Narrator) 与模型 Provider
│   ├── analyzers/                # Manifest、SDK 指纹、关联算法与隐私发现规则引擎
│   ├── api/                      # 模块化路由端点、Depends 依赖与安全中间件
│   ├── comparisons/              # APK 版本比对分析器
│   ├── core/                     # APK 快照、解包缓存、路径安全与 HMAC 脱敏
│   ├── frida/                    # Frida 诊断、会话控制与 Native Bridge 兼容适配
│   ├── orchestration/            # 确认门、排他租约、Consent 检查点与清理管理
│   ├── pipelines/                # 静态分析、动态分析与全流程会话流水线编排
│   ├── repositories/             # SQLite 任务与步骤持久化仓储
│   ├── reporting/                # HTML / Markdown 报告生成器
│   ├── services/                 # 任务、AI 任务与应用名业务服务层
│   ├── tasks/                    # 任务 Pydantic 模型与运行时上下文
│   ├── tools/                    # 通用工具 (ADB 运行器、基础工具)
│   ├── traffic/                  # Mitm 代理会话、流量解析与 Zero-Leak 隐私保护
│   ├── container.py              # 全局服务单例与可注入会话工厂容器
│   └── main.py                   # FastAPI 应用入口与中间件配置
├── web/                          # 前端工程 (React 18 + Vite 6 + TypeScript)
│   ├── src/
│   │   ├── api/                  # 强类型后端 API 交互封装
│   │   ├── components/           # 页面部件 (Home、Analysis、Report、Layout、Traffic 等)
│   │   ├── hooks/                # TanStack Query 数据与 WebSocket 订阅 Hook
│   │   ├── pages/                # 12 个独立业务工作台页面组件
│   │   ├── router/               # 路由表定义与布局路由
│   │   ├── stores/               # Zustand 响应式状态管理
│   │   ├── types/                # OpenAPI 生成类型与前端业务类型定义
│   │   ├── tokens.css            # 设计令牌 (颜色、边距、阴影、层级)
│   │   └── index.css             # 基础排版、胶囊组件与动效样式
│   └── package.json
├── docs/                         # 平台架构文档、可靠性规范与真机验收归档
│   ├── archive/                  # 历史阶段临时文档与交付报告归档
│   └── ARCHITECTURE.md           # 平台系统架构与数据流向设计说明书
├── samples/                      # 待测 APK 安全存放目录
├── scripts/                      # 离线 Frida Agent 预构建与 OpenAPI 导出脚本
├── tests/                        # 后端自动化测试套件
├── openapi.json                  # 后端导出的 OpenAPI 契约快照
├── .env.example                  # 环境变量配置模板
├── pyproject.toml                # Python 工程与工具链配置
├── requirements.txt              # 依赖锁定清单
├── start-adsdk-agent.bat         # Windows 一键启动脚本
├── start-adsdk-agent.ps1         # PowerShell 一键启动脚本
├── start.sh                      # POSIX 一键启动脚本
├── stop-adsdk-agent.bat          # Windows 一键停止脚本
└── stop.sh                       # POSIX 一键停止脚本
```

</details>

---

## 许可证

本项目采用 [Apache License 2.0](LICENSE) 开源许可证。
