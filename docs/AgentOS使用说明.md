# AgentOS 使用说明（叠号 fork 新增）

## 目标页签
桌面端顶部「目标」：输入目标、选模板（PEER/DOE/角色SOP/PPT）、设预算，
创建后自动展开任务图；点目标看节点状态；「推进调度」把依赖已满足的
节点置为 running 并返回派发清单，审批节点会挂起等你点批准。

## 命令接口（Tauri invoke）
- agentos_health / agentos_create_goal / agentos_list_goals
- agentos_list_nodes / agentos_list_events（事件账本，after_seq 续读）
- agentos_assign_node（指派 provider+账号）/ agentos_advance（推进调度）
- agentos_complete_node（回填输出/成本/是否通过，verify 不通过自动返工）
- agentos_approve_node / agentos_templates / agentos_stats
- agentos_kb_add / agentos_kb_search（知识库，命中带文档出处）
- agentos_schedule_add / agentos_schedule_due（cron 定时，UTC 计算）

## 模板编写
模板定义在 src-tauri/src/agentos/mod.rs 的 builtin_templates()：
节点含 key/title/kind(task|approval|verify)/prompt/depends_on，
新增模板照此加一项即可；自定义模板持久化为后续项。

## 安全差异（相对上游）
遥测默认关；前端热更新禁用；AgentOS 数据独立存 agentos.db。
上游为 Apache-2.0，本 fork 保留其版权与许可。

## 能力增强（2026-12-24）
- **账号池**：「目标」页签账号池卡片加多个已登录账号（providerId+uuid），
  派发失败自动换号、失败账号冷却；派发策略可设超时与并发。池空时用单账号。
- **指挥官**：填目标标题点「派发指挥官生成计划」，账号返回 JSON 计划后
  自动建任务图，先批准「确认指挥官计划」节点再派发。
- **新模板**：辩论/投票选方案/评审打分选优，与 PEER 等并列。
- **长期记忆**：手动添加或从当前目标沉淀；派发时勾选注入，自动带相关记忆。
- **运行报告**：选目标点「生成当前目标报告」得 Markdown 复盘；卡片顶部
  是全局概览（成功率/成本/池健康）。
- **沙箱工具**：文件只在沙箱目录（默认 app 数据目录 agentos-sandbox）内
  读写，写需勾选确认；HTTP 抓取与全部调用记审计。
- **画布版本**：「存版本快照」保存当前画布，列表可恢复（恢复前自动备份）
  /删除；节点编辑可填分组名，同组同色边框。
- **定时**：预设或自定义 cron 添加，列表可启停/删除；触发日志在卡片下方。
