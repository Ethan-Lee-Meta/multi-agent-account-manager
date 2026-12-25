# AgentOS 安装流程（SmartScreen 规避）

Mary 2026-12-25 确认：下次安装按此流程，先「解除锁定」再双击，避免卡在
SmartScreen「Windows 已保护你的电脑」系统弹窗（该弹窗无法被远程控制点击）。

## 标准流程（每次下载新包）

1. 从 GitHub Actions run 页下载 `windows-x64-nsis` artifact，解压得到
   `AgentOS_<版本>_x64-setup.exe`。
2. **解除锁定**（关键一步，二选一）：
   - 图形界面：右键安装包 → 属性 → 底部勾选「解除锁定」→ 确定。
   - PowerShell：`Unblock-File -Path .\AgentOS_<版本>_x64-setup.exe`
   原理：下载文件带「来自互联网」标记（Mark of the Web），SmartScreen
   对未签名程序据此拦截；解除锁定只针对这一个文件，不降低系统整体防护。
3. 先关闭正在运行的 AgentOS（避免安装时弹 kill 当前程序的系统弹窗）。
4. 双击安装包，安装位置保持默认 `AppData\Local\AgentOS` 直接覆盖
   （与原版叠号并存、互不影响），一路下一步/完成。
5. 打开 AgentOS 实测：导航独立页、小豆完整豆包、拆子题、快捷键、
   创作工作台。

## 不采用的办法

- 关闭 SmartScreen（Windows 安全中心 → 应用和浏览器控制 → 基于信誉的
  保护）：所有下载程序都不再拦截，风险大，不为单个程序关闭。
- 长期正解是代码签名证书（OV/EV）在打包时签名，分发给他人时不再弹；
  当前自用阶段用「解除锁定」即可。

## 远程控制安装时的顺序

下载 → 解压 → 对 setup.exe 执行 Unblock-File（或右键属性勾解除锁定）→
确认 AgentOS 已关闭 → 双击安装 → 点下一步/完成 → 打开实测。
若仍出现 SmartScreen/UAC 系统弹窗，截图留证并停在该步等 Mary 点
「更多信息 → 仍要运行」，不要声称已安装。
