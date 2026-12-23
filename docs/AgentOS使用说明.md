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
