# 在叠号基础上做 AgentOS：改造方案 v1

基线：ldjx7/multi-agent-account-manager v0.9.13（Apache-2.0），2026-12-23 拉取。
前端已验证可构建（npm ci && npm run build 通过）；Rust 侧本机无工具链，未验证编译。

## 叠号已有的（直接复用，不重写）

- 平台与登录：Muse·Meta / Hark / Cue·Manus / 豆包 / ChatGPT·Dot / Gemini /
  自定义站点·API·CLI，网页隔离登录、OAuth、Cookie 导入、手机号验证码、扫码。
  实现在 `src-tauri/src/protocol_*.rs`（muse 11k 行、dot 5k 行等）与
  `session_manager/`、`platform.rs`（7.5k 行）。
- 多账号隔离与额度同步、群聊协作（含指挥官模式雏形
  `group_orchestrator.rs`：commander 拆任务、worker 执行、synthesis 汇总）。
- 本地 MCP 服务（`mcp_bridge.rs`）、创意画布、电脑控制、加密同步。

## 结构现实（改造时要小心）

- 前端是单文件 `src/main.ts`（33,784 行），不是组件化 React 工程
  （package.json 有 react 依赖但主界面在 main.ts）。改 UI 要小步切入，
  新功能优先做独立模块/新视图，不大改 main.ts。
- Rust 后端 7.8 万行，`lib.rs` 暴露 185 个 tauri command。
  新能力按同样方式加 command + 独立 .rs 模块。
- 官方发行版可能含闭源 Pro 模块；本仓库为开源部分，二次开发以此为准，
  保留 Apache-2.0 版权与 NOTICE 要求。

## 我们要加的（AgentOS 编排层）

1. **目标与任务图**：Goal → 多节点 TaskNode（依赖、并行、重试），
   指挥官模式从「群聊里拆任务」升级为结构化任务图；节点执行器 =
   叠号已有账号（会话类）或 API/CLI。
2. **事件账本**：append-only 事件表（目标/节点/账号/成本），
   支撑恢复、回放、审计；落在现有 SQLite 存储旁。
3. **预算与额度联动**：节点执行前查账号额度（复用额度同步），
   预算熔断暂停调度。
4. **模板**：PEER 分析、PPT 流水线、编码 SOP 三个模板，
   定义为任务图模板而非硬编码流程。
5. **成果物**：节点产出统一落 Artifact，群聊/画布只是视图。

## 顺序

- 第 1 步：任务图数据模型 + 事件账本（Rust 新模块 `agentos.rs` + command），
  前端加「目标」视图；执行先接已有群聊指挥官通道。
- 第 2 步：节点调度（依赖/并行/重试）+ 预算熔断。
- 第 3 步：三模板 + 成果物视图。
- 全程不碰 protocol_*.rs 的登录与协议实现，只通过现有 command 调用。

## 风险

- 平台协议与条款风险随叠号一并继承，会话账号执行依赖其协议维护。
- main.ts 单文件与 Rust 大模块使合并上游更新成本高；尽量只加新文件、
  少改原文件，方便跟上游同步。
