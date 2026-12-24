#[cfg(desktop)]
mod browser_bridge;
mod agentos;
mod desktop_tools;
mod doc_extract;
mod extensions;
mod group_orchestrator;
mod group_transport;
mod hot_update;
#[cfg(desktop)]
mod im_channel;
#[cfg(desktop)]
mod mcp_bridge;
mod note_agent;
mod observability;
mod platform;
mod protocol_client;
mod protocol_cue;
mod protocol_dot;
mod protocol_gemini;
mod protocol_hark;
mod protocol_muse;
mod protocol_xiaodou;
mod providers;
mod proxy_bridge;
mod self_hosted_sync;
mod session_manager;
mod singbox_sidecar;
mod site_adapters;
mod storage;
mod sync_bundle;
mod updater;
mod welfare;

use platform::ProxyTestResult;
use session_manager::{
  CachedMediaPayload, ImportSyncBundleResponse, ManagerSnapshot, ScanQrResult, SessionManager,
  APP_TITLE,
};
use site_adapters::SiteAdaptersSnapshot;
use storage::{
  AccountKey, BrowserBridgeStatus, ComputerUseSettings, ExternalAgentKind,
  GroupMemberRole, GroupSharedSkill, GroupWorkflowMode, ImChannelConfig, ImChannelRuntimeStatus,
  ImWechatQrPollResult, ImWechatQrStartResult, LocalMcpStatus, McpServerConfig, McpToolTestResult,
  SubscriptionNode,
};
use sync_bundle::{
  CloudSyncConfigQrResult, CloudSyncPushResult, CloudSyncRequestConfig, CloudSyncTestResult,
  ExportSyncBundleResponse, LanSyncShareInfo, WebDavPushResult, WebDavTestResult,
};
#[cfg(desktop)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Manager, State};
use updater::{InstallUpdateOutcome, InstallUpdateRequest, UpdateCheckResult};

#[cfg(desktop)]
static QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(desktop)]
static MANAGER_UI_MOUNTED: AtomicBool = AtomicBool::new(false);

#[cfg(desktop)]
struct TrayItems {
  toggle: tauri::menu::MenuItem<tauri::Wry>,
  quit: tauri::menu::MenuItem<tauri::Wry>,
}

#[tauri::command]
async fn get_manager_state(mgr: State<'_, Arc<SessionManager>>) -> Result<ManagerSnapshot, String> {
  if let Some(error) = mgr.storage_error().await {
    return Err(error);
  }
  Ok(mgr.get_snapshot().await)
}

#[tauri::command]
fn mark_manager_ui_painted(app: AppHandle) {
  #[cfg(desktop)]
  MANAGER_UI_MOUNTED.store(true, Ordering::SeqCst);
  if let Ok(dir) = app.path().app_data_dir() {
    hot_update::mark_hot_bundle_boot_ok(&dir);
  }
}

#[tauri::command]
async fn select_provider(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  mgr.select_provider(&app, &provider_id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn add_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  alias: String,
  proxy_url: Option<String>,
  timezone: Option<String>,
  raw_cookies: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
  proxy_relay_url: Option<String>,
  proxy_skip_system_proxy: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .add_account(
      &app,
      &provider_id,
      &alias,
      proxy_url.as_deref(),
      timezone.as_deref(),
      raw_cookies.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
      proxy_relay_url.as_deref(),
      proxy_skip_system_proxy,
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn rename_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
  alias: String,
  proxy_url: Option<String>,
  timezone: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
  proxy_relay_url: Option<String>,
  proxy_skip_system_proxy: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .update_account_settings(
      &app,
      &provider_id,
      &uuid,
      &alias,
      proxy_url.as_deref(),
      timezone.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
      proxy_relay_url.as_deref(),
      proxy_skip_system_proxy,
    )
    .await
}

#[tauri::command]
async fn copy_account_cookie(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以复制 Cookie".to_string());
  }
  mgr.copy_account_cookie(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn import_account_cookies(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  raw_cookies: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入 Cookie".to_string());
  }
  mgr
    .import_account_cookies(&app, &provider_id, &uuid, &raw_cookies)
    .await
}

#[tauri::command]
async fn start_cue_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起 Cue 登录".to_string());
  }
  mgr.start_cue_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn import_cue_token_or_cookies(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  raw_input: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入 Cue 凭据".to_string());
  }
  mgr.import_cue_token_or_cookies(&app, &uuid, &raw_input).await
}

#[tauri::command]
async fn refresh_cue_account_status(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.refresh_cue_account_status(&app, &uuid).await
}

#[tauri::command]
async fn sync_cue_agents(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.sync_cue_agents(&app, &uuid).await
}

#[tauri::command]
async fn select_cue_agent(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
  agent_uid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.select_cue_agent(&app, &uuid, &agent_uid).await
}

#[tauri::command]
async fn save_cue_custom_role(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
  role_id: Option<String>,
  name: String,
  session_uid: Option<String>,
  role_prompt: Option<String>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .save_cue_custom_role(
      &app,
      &uuid,
      role_id.as_deref(),
      &name,
      session_uid.as_deref(),
      role_prompt.as_deref(),
    )
    .await
}

#[tauri::command]
async fn delete_cue_custom_role(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
  role_id: String,
) -> Result<ManagerSnapshot, String> {
  mgr.delete_cue_custom_role(&app, &uuid, &role_id).await
}

#[tauri::command]
async fn logout_cue_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.logout_cue_account(&app, &uuid).await
}

#[tauri::command]
async fn start_xiaodou_qr_login(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<session_manager::XiaodouQrStartResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起小豆扫码登录".to_string());
  }
  mgr.start_xiaodou_qr_login(&uuid).await
}

#[tauri::command]
async fn poll_xiaodou_qr_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  token: String,
) -> Result<session_manager::XiaodouQrPollResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以轮询小豆扫码状态".to_string());
  }
  mgr.poll_xiaodou_qr_login(&app, &uuid, &token).await
}

#[tauri::command]
async fn logout_xiaodou_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出小豆账号".to_string());
  }
  mgr.logout_xiaodou_account(&app, &uuid).await
}

#[tauri::command]
async fn start_dot_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起 ChatGPT Dot 授权登录".to_string());
  }
  mgr.start_dot_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn cancel_dot_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消 ChatGPT Dot 登录等待".to_string());
  }
  mgr.cancel_dot_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn complete_dot_oauth_callback(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  input: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入 ChatGPT Dot 授权凭据".to_string());
  }
  mgr.complete_dot_oauth_callback(&app, &uuid, &input).await
}

#[tauri::command]
async fn logout_dot_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出 ChatGPT Dot 账号".to_string());
  }
  mgr.logout_dot_account(&app, &uuid).await
}

#[tauri::command]
async fn start_gemini_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起 Gemini 外部浏览器登录".to_string());
  }
  mgr.start_gemini_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn cancel_gemini_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消 Gemini 登录等待".to_string());
  }
  mgr.cancel_gemini_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn send_xiaodou_sms_code(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  mobile: String,
) -> Result<session_manager::XiaodouSmsSendResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送小豆短信验证码".to_string());
  }
  mgr.send_xiaodou_sms_code(&uuid, &mobile).await
}

#[tauri::command]
async fn login_xiaodou_sms_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  mobile: String,
  code: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以登录小豆账号".to_string());
  }
  mgr.login_xiaodou_sms_code(&app, &uuid, &mobile, &code).await
}

#[tauri::command]
async fn open_xiaodou_sso_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开小豆认证窗口".to_string());
  }
  mgr.open_xiaodou_sso_login(&app, &uuid).await
}

#[tauri::command]
async fn check_xiaodou_login_status(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以同步小豆登录态".to_string());
  }
  mgr.check_xiaodou_login_status(&app, &uuid).await
}

#[tauri::command]
async fn cancel_cue_browser_waiting(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消浏览器等待".to_string());
  }
  mgr.cancel_cue_browser_waiting(&app, &uuid).await
}

#[tauri::command]
async fn reopen_hark_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉起 Hark 登录".to_string());
  }
  mgr.reopen_hark_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn cancel_hark_browser_waiting(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消浏览器等待".to_string());
  }
  mgr.cancel_hark_browser_waiting(&app, &uuid).await
}

#[tauri::command]
async fn send_cue_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  content: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送 Cue 单聊消息".to_string());
  }
  mgr.send_cue_direct_message(&app, &uuid, &content).await
}

#[tauri::command]
async fn clear_cue_direct_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启 Cue 新对话".to_string());
  }
  mgr.clear_cue_direct_chat(&app, &uuid).await
}

#[tauri::command]
async fn set_account_lightweight_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换轻量单聊模式".to_string());
  }
  mgr
    .set_account_lightweight_chat(&app, &provider_id, &uuid, enabled)
    .await
}

#[tauri::command]
async fn prewarm_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以预热账号".to_string());
  }
  mgr.prewarm_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn batch_set_lightweight_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以批量切换轻量模式".to_string());
  }
  mgr.batch_set_lightweight_chat(&app, enabled).await
}

#[tauri::command]
async fn send_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  content: String,
  attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送单聊消息".to_string());
  }
  mgr
    .send_direct_message(&app, &provider_id, &uuid, &content, attachments)
    .await
}

#[tauri::command]
async fn resolve_direct_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
  decision: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理单聊授权".to_string());
  }
  mgr
    .resolve_direct_approval(&app, &provider_id, &uuid, &msg_id, &decision)
    .await
}

#[tauri::command]
async fn clear_direct_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启新对话".to_string());
  }
  mgr.clear_direct_chat(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn cancel_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止单聊回复".to_string());
  }
  mgr
    .cancel_direct_message(&app, &provider_id, &uuid, &msg_id)
    .await
}

#[tauri::command]
async fn retry_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重试单聊回复".to_string());
  }
  mgr
    .retry_direct_message(&app, &provider_id, &uuid, &msg_id)
    .await
}

#[tauri::command]
async fn export_chat_markdown(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  filename: String,
  content: String,
) -> Result<session_manager::ExportChatMarkdownResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出对话记录".to_string());
  }
  mgr.export_chat_markdown(&app, &filename, &content).await
}

#[tauri::command]
async fn set_protocol_capture_enabled(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换协议抓包诊断".to_string());
  }
  mgr.set_protocol_capture_enabled(&app, enabled).await
}

#[tauri::command]
async fn export_protocol_capture(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<session_manager::ExportProtocolCaptureResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出协议抓包日志".to_string());
  }
  mgr.export_protocol_capture(&app).await
}

#[tauri::command]
async fn remove_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.remove_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn reorder_accounts(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  ordered_uuids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调整账号顺序".to_string());
  }
  mgr.reorder_accounts(&provider_id, ordered_uuids).await
}

#[tauri::command]
async fn reorder_providers(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  ordered_provider_ids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调整服务顺序".to_string());
  }
  mgr.reorder_providers(ordered_provider_ids).await
}

#[tauri::command]
async fn reorder_group_chats(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  ordered_group_ids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调整群聊顺序".to_string());
  }
  mgr.reorder_group_chats(ordered_group_ids).await
}

#[tauri::command]
async fn reveal_downloaded_file(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  download_id: u64,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开下载文件夹".to_string());
  }
  mgr.reveal_downloaded_file(download_id).await
}

#[tauri::command]
async fn pick_download_directory(
  app: AppHandle,
  webview: tauri::Webview,
  current_directory: Option<std::path::PathBuf>,
) -> Result<Option<String>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以选择下载目录".to_string());
  }
  #[cfg(desktop)]
  {
    use tauri_plugin_dialog::DialogExt;

    let mut dialog = app.dialog().file().set_parent(&webview.window());
    if let Some(directory) = current_directory
      .filter(|path| path.is_absolute() && path.is_dir())
      .or_else(|| app.path().download_dir().ok())
    {
      dialog = dialog.set_directory(directory);
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    dialog.pick_folder(move |path| {
      let _ = sender.send(path);
    });
    receiver
      .await
      .map_err(|_| "无法打开目录选择器".to_string())?
      .map(|path| {
        path.into_path()
          .map_err(|err| err.to_string())?
          .into_os_string()
          .into_string()
          .map_err(|_| "下载目录路径包含不支持的字符".to_string())
      })
      .transpose()
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, current_directory);
    Err("当前平台不支持选择下载目录".to_string())
  }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PickedLocalAttachment {
  name: String,
  mime_type: String,
  size: u64,
  is_binary: bool,
  #[serde(skip_serializing_if = "Option::is_none")]
  text_content: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  data_base64: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  preview_data_url: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  local_path: Option<String>,
}

#[cfg(desktop)]
fn infer_picked_mime(path: &std::path::Path) -> &'static str {
  let ext = path
    .extension()
    .and_then(|s| s.to_str())
    .map(|s| s.to_ascii_lowercase())
    .unwrap_or_default();
  match ext.as_str() {
    "png" => "image/png",
    "jpg" | "jpeg" => "image/jpeg",
    "webp" => "image/webp",
    "gif" => "image/gif",
    "bmp" => "image/bmp",
    "svg" => "image/svg+xml",
    "avif" => "image/avif",
    "heic" => "image/heic",
    "heif" => "image/heif",
    "ico" => "image/x-icon",
    "mp4" | "m4v" => "video/mp4",
    "webm" => "video/webm",
    "mov" => "video/quicktime",
    "mkv" => "video/x-matroska",
    "avi" => "video/x-msvideo",
    "mp3" => "audio/mpeg",
    "wav" => "audio/wav",
    "ogg" | "opus" => "audio/ogg",
    "m4a" => "audio/mp4",
    "flac" => "audio/flac",
    "aac" => "audio/aac",
    "pdf" => "application/pdf",
    "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "doc" => "application/msword",
    "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "xls" => "application/vnd.ms-excel",
    "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "ppt" => "application/vnd.ms-powerpoint",
    "zip" => "application/zip",
    "7z" => "application/x-7z-compressed",
    "tar" => "application/x-tar",
    "gz" | "tgz" => "application/gzip",
    "json" => "application/json",
    "md" | "markdown" => "text/markdown",
    "csv" => "text/csv",
    "xml" => "application/xml",
    "html" | "htm" => "text/html",
    "txt" | "log" | "py" | "rs" | "ts" | "tsx" | "js" | "jsx" | "css" | "sql" | "sh"
    | "yaml" | "yml" | "toml" | "ini" => "text/plain",
    _ => "application/octet-stream",
  }
}

#[cfg(desktop)]
fn is_heic_mime_or_name(mime: &str, name: &str) -> bool {
  let m = mime.trim().to_ascii_lowercase();
  if m == "image/heic" || m == "image/heif" || m == "image/heic-sequence" || m == "image/heif-sequence" {
    return true;
  }
  let lower = name.trim().to_ascii_lowercase();
  lower.ends_with(".heic") || lower.ends_with(".heif")
}

#[cfg(desktop)]
fn run_cmd_with_timeout(cmd: &mut std::process::Command, timeout: std::time::Duration) -> bool {
  let Ok(mut child) = cmd
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::null())
    .spawn()
  else {
    return false;
  };
  let deadline = std::time::Instant::now() + timeout;
  loop {
    match child.try_wait() {
      Ok(Some(status)) => return status.success(),
      Ok(None) => {
        if std::time::Instant::now() >= deadline {
          let _ = child.kill();
          let _ = child.wait();
          return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
      }
      Err(_) => {
        let _ = child.kill();
        let _ = child.wait();
        return false;
      }
    }
  }
}

#[cfg(desktop)]
fn convert_heic_bytes_to_jpeg(bytes: &[u8]) -> Option<Vec<u8>> {
  let tmp_dir = std::env::temp_dir();
  let token = uuid::Uuid::new_v4().simple().to_string();
  let in_path = tmp_dir.join(format!("maam-heic-{token}.heic"));
  let out_path = tmp_dir.join(format!("maam-heic-{token}.jpg"));
  if std::fs::write(&in_path, bytes).is_err() {
    return None;
  }

  let cmd_timeout = std::time::Duration::from_secs(15);
  #[allow(unused_assignments)]
  let mut converted = false;
  #[cfg(target_os = "macos")]
  {
    let mut cmd = std::process::Command::new("/usr/bin/sips");
    cmd
      .args(["-s", "format", "jpeg", "-s", "formatOptions", "90"])
      .arg(&in_path)
      .arg("--out")
      .arg(&out_path);
    converted = run_cmd_with_timeout(&mut cmd, cmd_timeout);
  }
  #[cfg(windows)]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new("ffmpeg");
    cmd
      .args(["-y", "-i"])
      .arg(&in_path)
      .args(["-frames:v", "1", "-q:v", "2"])
      .arg(&out_path)
      .creation_flags(CREATE_NO_WINDOW);
    converted = run_cmd_with_timeout(&mut cmd, cmd_timeout);
    if !converted {
      let ps = r#"
$ErrorActionPreference='Stop'
$src = $env:MAAM_HEIC_SRC
$dst = $env:MAAM_HEIC_DST
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
$asTaskAction = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]
function Await($op,$t){ $m=$asTaskGeneric.MakeGenericMethod($t); $task=$m.Invoke($null,@($op)); $task.Wait(); $task.Result }
function AwaitAction($op){ $task=$asTaskAction.Invoke($null,@($op)); $task.Wait() }
[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime] | Out-Null
[Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics.Imaging,ContentType=WindowsRuntime] | Out-Null
[Windows.Graphics.Imaging.BitmapEncoder,Windows.Graphics.Imaging,ContentType=WindowsRuntime] | Out-Null
$inFile = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($src)) ([Windows.Storage.StorageFile])
$inStream = Await ($inFile.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($inStream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bmp = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$outDir = Split-Path -Parent $dst
$outName = Split-Path -Leaf $dst
$folder = Await ([Windows.Storage.StorageFolder]::GetFolderFromPathAsync($outDir)) ([Windows.Storage.StorageFolder])
$outFile = Await ($folder.CreateFileAsync($outName, [Windows.Storage.CreationCollisionOption]::ReplaceExisting)) ([Windows.Storage.StorageFile])
$outStream = Await ($outFile.OpenAsync([Windows.Storage.FileAccessMode]::ReadWrite)) ([Windows.Storage.Streams.IRandomAccessStream])
$encoder = Await ([Windows.Graphics.Imaging.BitmapEncoder]::CreateAsync([Windows.Graphics.Imaging.BitmapEncoder]::JpegEncoderId, $outStream)) ([Windows.Graphics.Imaging.BitmapEncoder])
$encoder.SetSoftwareBitmap($bmp)
AwaitAction ($encoder.FlushAsync())
$inStream.Dispose(); $outStream.Dispose()
"#;
      let mut ps_cmd = std::process::Command::new("powershell");
      ps_cmd
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .env("MAAM_HEIC_SRC", &in_path)
        .env("MAAM_HEIC_DST", &out_path)
        .creation_flags(CREATE_NO_WINDOW);
      converted = run_cmd_with_timeout(&mut ps_cmd, cmd_timeout);
    }
  }
  #[cfg(all(not(target_os = "macos"), not(windows)))]
  {
    let mut cmd = std::process::Command::new("heif-convert");
    cmd.arg(&in_path).arg(&out_path);
    converted = run_cmd_with_timeout(&mut cmd, cmd_timeout);
    if !converted {
      let mut ff_cmd = std::process::Command::new("ffmpeg");
      ff_cmd
        .args(["-y", "-i"])
        .arg(&in_path)
        .args(["-frames:v", "1", "-q:v", "2"])
        .arg(&out_path);
      converted = run_cmd_with_timeout(&mut ff_cmd, cmd_timeout);
    }
  }

  let out_bytes = if converted {
    std::fs::read(&out_path).ok().filter(|b| !b.is_empty())
  } else {
    None
  };
  let _ = std::fs::remove_file(&in_path);
  let _ = std::fs::remove_file(&out_path);
  out_bytes
}

#[cfg(desktop)]
fn replace_ext_with_jpg(name: &str) -> String {
  match name.rfind('.') {
    Some(idx) if idx > 0 => format!("{}.jpg", &name[..idx]),
    _ => format!("{name}.jpg"),
  }
}

#[cfg(desktop)]
fn can_preview_image_mime(mime: &str) -> bool {
  let m = mime.to_ascii_lowercase();
  if m == "image/heic"
    || m == "image/heif"
    || m == "image/heic-sequence"
    || m == "image/heif-sequence"
  {
    return cfg!(target_os = "macos");
  }
  m.starts_with("image/")
}

#[tauri::command]
async fn read_clipboard_image(
  webview: tauri::Webview,
) -> Result<Option<PickedLocalAttachment>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取剪贴板图片".to_string());
  }
  #[cfg(desktop)]
  {
    use base64::Engine as _;
    let res = tokio::task::spawn_blocking(|| -> Result<Option<PickedLocalAttachment>, String> {
      let mut cb = match arboard::Clipboard::new() {
        Ok(c) => c,
        Err(_) => return Ok(None),
      };
      let img = match cb.get_image() {
        Ok(i) => i,
        Err(_) => return Ok(None),
      };
      if img.width == 0 || img.height == 0 || img.bytes.is_empty() {
        return Ok(None);
      }
      let rgba = image::RgbaImage::from_raw(
        img.width as u32,
        img.height as u32,
        img.bytes.into_owned(),
      )
      .ok_or_else(|| "剪贴板图片像素数据无效".to_string())?;
      let mut png_bytes = Vec::new();
      let mut cursor = std::io::Cursor::new(&mut png_bytes);
      image::DynamicImage::ImageRgba8(rgba)
        .write_to(&mut cursor, image::ImageFormat::Png)
        .map_err(|e| format!("编码剪贴板图片失败: {e}"))?;
      if png_bytes.is_empty() || png_bytes.len() > 50 * 1024 * 1024 {
        return Ok(None);
      }
      let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
      let name = format!("screenshot-{ts}.png");
      let size = png_bytes.len() as u64;
      let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
      let preview_data_url = if png_bytes.len() <= 12 * 1024 * 1024 {
        Some(format!("data:image/png;base64,{b64}"))
      } else {
        None
      };
      Ok(Some(PickedLocalAttachment {
        name,
        mime_type: "image/png".to_string(),
        size,
        is_binary: true,
        text_content: None,
        data_base64: Some(b64),
        preview_data_url,
        local_path: None,
      }))
    })
    .await
    .map_err(|e| format!("读取剪贴板图片失败: {e}"))??;
    Ok(res)
  }
  #[cfg(not(desktop))]
  {
    Ok(None)
  }
}

#[tauri::command]
async fn convert_heic_to_jpeg(
  webview: tauri::Webview,
  name: String,
  data_base64: String,
) -> Result<Option<PickedLocalAttachment>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以转换图片".to_string());
  }
  #[cfg(desktop)]
  {
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
      .decode(data_base64.trim())
      .map_err(|e| format!("解码 HEIC 数据失败: {e}"))?;
    if raw.is_empty() || raw.len() > 50 * 1024 * 1024 {
      return Ok(None);
    }
    let converted = tokio::task::spawn_blocking(move || convert_heic_bytes_to_jpeg(&raw))
      .await
      .map_err(|e| format!("转换 HEIC 失败: {e}"))?;
    let Some(jpg_bytes) = converted else {
      return Ok(None);
    };
    let size = jpg_bytes.len() as u64;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&jpg_bytes);
    let preview_data_url = if jpg_bytes.len() <= 12 * 1024 * 1024 {
      Some(format!("data:image/jpeg;base64,{b64}"))
    } else {
      None
    };
    Ok(Some(PickedLocalAttachment {
      name: replace_ext_with_jpg(&name),
      mime_type: "image/jpeg".to_string(),
      size,
      is_binary: true,
      text_content: None,
      data_base64: Some(b64),
      preview_data_url,
      local_path: None,
    }))
  }
  #[cfg(not(desktop))]
  {
    let _ = (name, data_base64);
    Ok(None)
  }
}

#[tauri::command]
async fn pick_local_attachment_files(
  app: AppHandle,
  webview: tauri::Webview,
  max_count: Option<usize>,
) -> Result<Vec<PickedLocalAttachment>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以选择附件".to_string());
  }
  #[cfg(desktop)]
  {
    use base64::Engine as _;
    use tauri_plugin_dialog::DialogExt;

    let cap = max_count.unwrap_or(6).clamp(1, 6);
    let (sender, receiver) = tokio::sync::oneshot::channel();
    app
      .dialog()
      .file()
      .set_parent(&webview.window())
      .pick_files(move |paths| {
        let _ = sender.send(paths);
      });
    let picked = receiver
      .await
      .map_err(|_| "无法打开文件选择器".to_string())?;
    let Some(file_paths) = picked else {
      return Ok(Vec::new());
    };
    const INLINE_UPLOAD_LIMIT: u64 = 50 * 1024 * 1024;
    let paths: Vec<std::path::PathBuf> = file_paths
      .into_iter()
      .take(cap)
      .filter_map(|fp| fp.into_path().ok())
      .collect();
    let out = tokio::task::spawn_blocking(move || {
      let mut out = Vec::new();
      for path in paths {
        let Ok(meta) = std::fs::metadata(&path) else {
          continue;
        };
        if !meta.is_file() {
          continue;
        }
        let size = meta.len();
        let name = path
          .file_name()
          .map(|s| s.to_string_lossy().to_string())
          .filter(|s| !s.is_empty())
          .unwrap_or_else(|| "file.bin".to_string());
        let abs_str = path.to_string_lossy().to_string();
        let mime = infer_picked_mime(&path).to_string();
        let is_img = mime.starts_with("image/");
        let is_media = is_img || mime.starts_with("video/") || mime.starts_with("audio/");

        if size > INLINE_UPLOAD_LIMIT {
          out.push(PickedLocalAttachment {
            name,
            mime_type: mime,
            size,
            is_binary: true,
            text_content: None,
            data_base64: None,
            preview_data_url: None,
            local_path: Some(abs_str),
          });
          continue;
        }

        let Ok(mut bytes) = std::fs::read(&path) else {
          continue;
        };
        let mut name = name;
        let mut mime = mime;
        let mut size = size;
        let mut local_path = Some(abs_str);
        if is_heic_mime_or_name(&mime, &name) {
          if let Some(jpg) = convert_heic_bytes_to_jpeg(&bytes) {
            name = replace_ext_with_jpg(&name);
            mime = "image/jpeg".to_string();
            size = jpg.len() as u64;
            bytes = jpg;
            local_path = None;
          }
        }
        if !is_media && bytes.len() <= 60 * 1024 && !bytes.contains(&0) {
          if let Ok(text) = std::str::from_utf8(&bytes) {
            out.push(PickedLocalAttachment {
              name,
              mime_type: mime,
              size,
              is_binary: false,
              text_content: Some(text.to_string()),
              data_base64: None,
              preview_data_url: None,
              local_path,
            });
            continue;
          }
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let preview_data_url = if can_preview_image_mime(&mime) && bytes.len() <= 12 * 1024 * 1024 {
          Some(format!("data:{mime};base64,{b64}"))
        } else {
          None
        };
        out.push(PickedLocalAttachment {
          name,
          mime_type: mime,
          size,
          is_binary: true,
          text_content: None,
          data_base64: Some(b64),
          preview_data_url,
          local_path,
        });
      }
      out
    })
    .await
    .map_err(|e| format!("读取附件失败: {e}"))?;
    Ok(out)
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, max_count);
    Err("移动端请使用系统文件选择器".to_string())
  }
}

#[tauri::command]
async fn switch_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.switch_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn set_modal_active(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  active: bool,
) -> Result<(), String> {
  mgr.set_modal_active(&app, active).await
}

#[tauri::command]
async fn focus_manager_webview(webview: tauri::Webview) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以请求焦点".to_string());
  }
  #[cfg(desktop)]
  platform::focus_desktop_webview(&webview);
  Ok(())
}

#[tauri::command]
async fn open_muse_network_url(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  url: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开 Muse 互联链接".to_string());
  }
  mgr.open_muse_network_url(&app, &uuid, url).await
}

#[tauri::command]
async fn set_ui_zoom(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  zoom_percent: u16,
  persist: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改缩放比例".to_string());
  }
  mgr
    .set_ui_zoom(&app, zoom_percent, persist.unwrap_or(true))
    .await
}

#[tauri::command]
async fn set_desktop_drawer_open(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  open: bool,
) -> Result<(), String> {
  mgr.set_desktop_drawer_open(&app, open).await
}

#[tauri::command]
async fn set_desktop_left_pane_width(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  width: f64,
  top_offset: Option<f64>,
  right_inset: Option<f64>,
  bottom_inset: Option<f64>,
  viewport_width: Option<f64>,
  viewport_height: Option<f64>,
) -> Result<(), String> {
  mgr
    .set_desktop_left_pane_width(
      &app,
      width,
      top_offset,
      right_inset,
      bottom_inset,
      viewport_width,
      viewport_height,
    )
    .await
}

#[tauri::command]
async fn set_app_theme(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  mode: String,
  effective_dark: bool,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换应用主题".to_string());
  }
  mgr.set_app_theme(&app, &mode, effective_dark).await
}

#[tauri::command]
async fn set_app_language(
  app: AppHandle,
  webview: tauri::Webview,
  language: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("Only the account manager can change the app language".to_string());
  }
  let english = match language.as_str() {
    "en" => true,
    "zh-CN" => false,
    _ => return Err("Unsupported app language".to_string()),
  };
  app.state::<Arc<SessionManager>>().set_ui_language(english);

  #[cfg(desktop)]
  {
    let (toggle, quit, tooltip) = if english {
      ("Show / Hide Window", "Quit 叠号", "叠号 · AI Account Manager")
    } else {
      ("显示 / 隐藏窗口", "退出叠号", "叠号 · AI 助手账号切换器")
    };
    let items = app.state::<TrayItems>();
    items.toggle.set_text(toggle).map_err(|err| err.to_string())?;
    items.quit.set_text(quit).map_err(|err| err.to_string())?;
    if let Some(tray) = app.tray_by_id("main-tray") {
      tray.set_tooltip(Some(tooltip)).map_err(|err| err.to_string())?;
    }
  }

  #[cfg(mobile)]
  platform::mobile::set_ui_language(&app, english).await?;

  Ok(())
}

#[tauri::command]
async fn open_official_site(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  mgr.open_official_site(&app, &provider_id).await
}

#[tauri::command]
async fn resolve_uuid_conflict(
  mgr: State<'_, Arc<SessionManager>>,
  keep_provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.resolve_uuid_conflict(&keep_provider_id, &uuid).await
}

#[tauri::command]
async fn dismiss_notice(mgr: State<'_, Arc<SessionManager>>) -> Result<ManagerSnapshot, String> {
  Ok(mgr.dismiss_notice().await)
}

#[tauri::command]
async fn trigger_quota_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<ManagerSnapshot, String> {
  mgr.trigger_silent_sync(&app, true).await;
  Ok(mgr.get_snapshot().await)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn test_account_proxy(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  proxy_url: String,
  account_uuid: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
  proxy_relay_url: Option<String>,
  proxy_skip_system_proxy: Option<bool>,
) -> Result<ProxyTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试代理连接".to_string());
  }
  mgr
    .test_account_proxy(
      &app,
      &provider_id,
      &proxy_url,
      account_uuid.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
      proxy_relay_url.as_deref(),
      proxy_skip_system_proxy,
    )
    .await
}

#[tauri::command]
async fn update_relay_proxy_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  pool_id: Option<String>,
  node_id: Option<String>,
  manual_url: Option<String>,
  bypass_tun: Option<bool>,
  enable_ipv6: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置全局前置线路代理".to_string());
  }
  mgr
    .update_relay_proxy_settings(
      &app,
      enabled,
      pool_id.as_deref(),
      node_id.as_deref(),
      manual_url.as_deref(),
      bypass_tun,
      enable_ipv6,
    )
    .await
}

#[tauri::command]
async fn fetch_subscription_nodes(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  source: String,
) -> Result<Vec<SubscriptionNode>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取订阅节点".to_string());
  }
  mgr.fetch_subscription_nodes(&source).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn save_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  name: String,
  raw_proxies: Vec<String>,
  timezone: Option<String>,
  account_keys: Vec<AccountKey>,
  subscription_url: Option<String>,
  node_filter: Option<String>,
  subscription_nodes: Option<Vec<SubscriptionNode>>,
  bypass_tun: Option<bool>,
  dynamic_rotating: Option<bool>,
  enable_ipv6: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置代理池".to_string());
  }
  mgr
    .save_proxy_pool(
      &app,
      id.as_deref(),
      &name,
      &raw_proxies,
      timezone.as_deref(),
      &account_keys,
      subscription_url.as_deref(),
      node_filter.as_deref(),
      subscription_nodes,
      bypass_tun.unwrap_or(true),
      dynamic_rotating.unwrap_or(false),
      enable_ipv6,
    )
    .await
}

#[tauri::command]
async fn rotate_account_proxy_session(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以刷新代理会话".to_string());
  }
  mgr
    .rotate_account_proxy_session(&app, &provider_id, &uuid)
    .await
}

#[tauri::command]
async fn delete_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  pool_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除代理池".to_string());
  }
  mgr.delete_proxy_pool(&app, &pool_id).await
}

#[tauri::command]
async fn test_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  raw_proxies: Vec<String>,
  subscription_nodes: Option<Vec<SubscriptionNode>>,
  bypass_tun: Option<bool>,
  enable_ipv6: Option<bool>,
) -> Result<Vec<session_manager::ProxyPoolNodeTestResult>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测速代理池".to_string());
  }
  mgr
    .test_proxy_pool(
      &app,
      &provider_id,
      &raw_proxies,
      subscription_nodes,
      bypass_tun.unwrap_or(true),
      enable_ipv6,
    )
    .await
}

#[tauri::command]
async fn check_accounts_proxy_health(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
) -> Result<Vec<session_manager::AccountProxyHealthResult>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以检测代理延迟".to_string());
  }
  mgr.check_accounts_proxy_health(&provider_id).await
}

#[tauri::command]
async fn reload_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以刷新账号".to_string());
  }
  mgr.reload_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn clear_account_data(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以清理账号缓存".to_string());
  }
  mgr.clear_account_data(&app, &provider_id, &uuid).await
}

#[tauri::command]
fn record_telemetry_feature(feature: String) {
  observability::record_feature(&feature);
}

#[tauri::command]
fn record_client_diagnostic_log(level: String, category: String, message: String) {
  observability::log_event(&level, &category, &message);
}

#[tauri::command]
async fn build_diagnostic_preview(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<observability::DiagnosticPreview, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可预览诊断日志".to_string());
  }
  Ok(mgr.build_diagnostic_preview().await)
}

#[tauri::command]
async fn export_diagnostic_bundle(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  summary: Option<String>,
) -> Result<observability::DiagnosticSubmitResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可导出诊断日志".to_string());
  }
  mgr.export_diagnostic_bundle(&app, summary).await
}

#[tauri::command]
async fn submit_diagnostic_report(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  summary: Option<String>,
) -> Result<observability::DiagnosticSubmitResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可上报诊断日志".to_string());
  }
  mgr.submit_diagnostic_report(&app, summary).await
}

#[tauri::command]
async fn update_app_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  minimize_to_tray: bool,
  prevent_sleep: Option<bool>,
  telemetry_enabled: Option<bool>,
  global_shortcut: String,
  auto_approve: Option<bool>,
  isolate_same_proxy_keep_alive: Option<bool>,
  max_warm_desktop_views: Option<u8>,
  idle_reclaim_mins: Option<u16>,
  silent_sync_interval_mins: Option<u16>,
  enable_protocol_transport: Option<bool>,
  ui_zoom_percent: Option<u16>,
  reply_notification_enabled: Option<bool>,
  reply_sound_enabled: Option<bool>,
  reply_sound_preset: Option<String>,
  reply_sound_volume: Option<u8>,
  reply_sound_custom_name: Option<String>,
  reply_sound_custom_data_url: Option<String>,
  clear_reply_sound_custom: Option<bool>,
  notify_only_when_background: Option<bool>,
  download_directory: Option<String>,
  translation_engine: Option<String>,
  translation_target_lang: Option<String>,
  translation_secondary_lang: Option<String>,
  translation_muse_uuids: Option<Vec<String>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改应用设置".to_string());
  }
  mgr
    .update_app_settings(
      &app,
      minimize_to_tray,
      prevent_sleep,
      telemetry_enabled,
      &global_shortcut,
      auto_approve,
      isolate_same_proxy_keep_alive,
      max_warm_desktop_views,
      idle_reclaim_mins,
      silent_sync_interval_mins,
      enable_protocol_transport,
      ui_zoom_percent,
      reply_notification_enabled,
      reply_sound_enabled,
      reply_sound_preset,
      reply_sound_volume,
      reply_sound_custom_name,
      reply_sound_custom_data_url,
      clear_reply_sound_custom,
      notify_only_when_background,
      download_directory,
      translation_engine,
      translation_target_lang,
      translation_secondary_lang,
      translation_muse_uuids,
    )
    .await
}

#[tauri::command]
async fn translate_text(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  text: String,
  target_lang_override: Option<String>,
) -> Result<storage::TranslateTextResult, String> {
  if webview.label() != "manager" {
    return Err("仅主管理页可调用翻译".to_string());
  }
  mgr
    .translate_text(&app, &text, target_lang_override.as_deref())
    .await
}

#[tauri::command]
async fn test_reply_notification(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enable_popup: bool,
  enable_sound: bool,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试通知".to_string());
  }
  mgr.test_reply_notification(&app, enable_popup, enable_sound).await
}

#[tauri::command]
async fn switch_direct_chat_topic(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  topic_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换对话话题".to_string());
  }
  mgr
    .switch_direct_chat_topic(&app, &provider_id, &uuid, &topic_id)
    .await
}

#[tauri::command]
async fn delete_direct_chat_topic(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  topic_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除历史话题".to_string());
  }
  mgr
    .delete_direct_chat_topic(&app, &provider_id, &uuid, &topic_id)
    .await
}

#[tauri::command]
async fn save_prompt_template(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  shortcut: String,
  title: String,
  content: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存提示词模板".to_string());
  }
  mgr
    .save_prompt_template(&app, id.as_deref(), &shortcut, &title, &content)
    .await
}

#[tauri::command]
async fn delete_prompt_template(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除提示词模板".to_string());
  }
  mgr.delete_prompt_template(&app, &id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn upsert_note(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  title: String,
  content: String,
  tags: Vec<String>,
  pinned: bool,
  source_label: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存笔记".to_string());
  }
  mgr
    .upsert_note(
      &app,
      id.as_deref(),
      &title,
      &content,
      tags,
      pinned,
      source_label.as_deref(),
    )
    .await
}

#[tauri::command]
async fn delete_note(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  note_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除笔记".to_string());
  }
  mgr.delete_note(&app, &note_id).await
}

#[tauri::command]
async fn set_ai_note_access(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换 AI 笔记本权限".to_string());
  }
  mgr.set_ai_note_access(&app, enabled).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn resolve_ai_note_action(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  scope: String,
  target_id: String,
  msg_id: String,
  action_id: String,
  approve: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理 AI 笔记请求".to_string());
  }
  mgr
    .resolve_ai_note_action(&app, &scope, &target_id, &msg_id, &action_id, approve)
    .await
}

#[tauri::command]
async fn undo_ai_note_action(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  scope: String,
  target_id: String,
  msg_id: String,
  action_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以撤销 AI 笔记操作".to_string());
  }
  mgr
    .undo_ai_note_action(&app, &scope, &target_id, &msg_id, &action_id)
    .await
}

#[tauri::command]
async fn export_note_markdown(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  note_id: String,
) -> Result<session_manager::ExportChatMarkdownResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出笔记".to_string());
  }
  mgr.export_note_markdown(&app, &note_id).await
}


// ---------- AgentOS 第三轮：笔记本工具 + 失败系统通知 ----------
// 笔记本经上游 SessionManager 存储层 API 访问，不直接改 accounts.json。

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentosNoteSummary {
  id: String,
  title: String,
  preview: String,
  tags: Vec<String>,
  pinned: bool,
  updated_at_ms: u64,
}

#[tauri::command]
async fn agentos_tool_note_list(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<Vec<AgentosNoteSummary>, String> {
  let snap = mgr.get_snapshot().await;
  agentos::enhance::audit_tool(&app, "note_list", "", true);
  Ok(snap.notes.iter().map(|n| AgentosNoteSummary {
    id: n.id.clone(),
    title: n.title.clone(),
    preview: n.content.chars().take(200).collect(),
    tags: n.tags.clone(),
    pinned: n.pinned,
    updated_at_ms: n.updated_at_ms,
  }).collect())
}

#[tauri::command]
async fn agentos_tool_note_read(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  note_id: String,
) -> Result<storage::NoteRecord, String> {
  let snap = mgr.get_snapshot().await;
  let note = snap.notes.iter().find(|n| n.id == note_id.trim()).cloned();
  agentos::enhance::audit_tool(&app, "note_read", &note_id, note.is_some());
  note.ok_or_else(|| "未找到对应的笔记".to_string())
}

/// 把节点产物追加保存为新笔记（不覆盖已有笔记）；写需 approved 审批。
#[tauri::command]
async fn agentos_tool_note_save(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  title: String,
  content: String,
  tags: Vec<String>,
  approved: bool,
) -> Result<AgentosNoteSummary, String> {
  if let Err(e) = agentos::enhance::validate_note_save(&title, &content, approved) {
    agentos::enhance::audit_tool(&app, "note_save", &title, false);
    return Err(e);
  }
  let snap = mgr.upsert_note(
    &app, None, &title, &content, tags, false, Some("AgentOS 工具"),
  ).await?;
  agentos::enhance::audit_tool(&app, "note_save", &title, true);
  snap.notes.iter()
    .max_by_key(|n| n.updated_at_ms)
    .map(|n| AgentosNoteSummary {
      id: n.id.clone(), title: n.title.clone(),
      preview: n.content.chars().take(200).collect(),
      tags: n.tags.clone(), pinned: n.pinned, updated_at_ms: n.updated_at_ms,
    })
    .ok_or_else(|| "笔记保存后未找到记录".to_string())
}

/// 失败系统通知：受 agentos 设置开关控制（默认开），复用上游已引入的
/// tauri-plugin-notification（与回复通知同一插件/权限流程）。
#[tauri::command]
fn agentos_notify_failure(app: AppHandle, title: String, detail: String) -> Result<bool, String> {
  if !agentos::enhance::notify_is_enabled(&app) {
    return Ok(false);
  }
  use tauri_plugin_notification::{NotificationExt, PermissionState};
  let notif = app.notification();
  let mut perm = notif.permission_state().unwrap_or(PermissionState::Denied);
  if matches!(perm, PermissionState::Prompt | PermissionState::PromptWithRationale) {
    perm = notif.request_permission().unwrap_or(PermissionState::Denied);
  }
  if perm != PermissionState::Granted {
    return Ok(false);
  }
  notif.builder()
    .title(if title.trim().is_empty() { "AgentOS 运行失败".to_string() } else { title })
    .body(agentos::enhance::notify_body(&detail))
    .show()
    .map_err(|e| e.to_string())?;
  Ok(true)
}

#[tauri::command]
async fn add_custom_provider(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  name: String,
  short_name: Option<String>,
  entry_url: String,
  allowed_hosts: Option<Vec<String>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以添加自定义站点".to_string());
  }
  mgr
    .add_custom_provider(
      &app,
      &name,
      short_name.as_deref(),
      &entry_url,
      allowed_hosts.unwrap_or_default(),
    )
    .await
}

#[tauri::command]
async fn delete_custom_provider(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除自定义站点".to_string());
  }
  mgr.delete_custom_provider(&app, &provider_id).await
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BrowserBridgeUpdateResponse {
  snapshot: ManagerSnapshot,
  status: BrowserBridgeStatus,
}

#[tauri::command]
async fn get_browser_bridge_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<BrowserBridgeStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看浏览器伴侣状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_browser_bridge_status().await)
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(BrowserBridgeStatus {
      supported: false,
      enabled: false,
      running: false,
      port: storage::DEFAULT_BROWSER_BRIDGE_PORT,
      connected_clients: 0,
      last_error: None,
      extension_dir: None,
    })
  }
}

#[tauri::command]
async fn get_local_mcp_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<LocalMcpStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看本地 MCP 状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_local_mcp_status())
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(LocalMcpStatus {
      supported: false,
      enabled: false,
      running: false,
      port: storage::default_local_mcp_port(),
      token: String::new(),
      endpoint: String::new(),
      last_error: None,
    })
  }
}

#[tauri::command]
async fn update_local_mcp_server(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  port: u16,
  regenerate_token: Option<bool>,
) -> Result<LocalMcpStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置本地 MCP Server".to_string());
  }
  #[cfg(desktop)]
  {
    let (_snap, status) = mgr
      .update_local_mcp_server(&app, enabled, port, regenerate_token.unwrap_or(false))
      .await?;
    Ok(status)
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, enabled, port, regenerate_token);
    Err("本地 MCP Server 仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn upsert_mcp_server(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: McpServerConfig,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理 MCP 扩展".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.upsert_mcp_server(&app, config).await
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, config);
    Err("MCP 扩展仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn delete_mcp_server(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理 MCP 扩展".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.delete_mcp_server(&app, &id).await
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, id);
    Err("MCP 扩展仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn test_mcp_server(
  webview: tauri::Webview,
  config: McpServerConfig,
) -> Result<McpToolTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试 MCP 扩展".to_string());
  }
  #[cfg(desktop)]
  {
    match mcp_bridge::list_server_tools(&config).await {
      Ok(tools) => Ok(McpToolTestResult {
        ok: true,
        tools,
        error: None,
      }),
      Err(err) => Ok(McpToolTestResult {
        ok: false,
        tools: Vec::new(),
        error: Some(err),
      }),
    }
  }
  #[cfg(not(desktop))]
  {
    let _ = config;
    Err("MCP 扩展仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn update_browser_bridge_config(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  port: u16,
  max_agent_steps: u8,
  require_approval_for_sensitive: bool,
  regenerate_token: Option<bool>,
) -> Result<BrowserBridgeUpdateResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置浏览器伴侣".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, status) = mgr
      .update_browser_bridge_config(
        &app,
        enabled,
        port,
        max_agent_steps,
        require_approval_for_sensitive,
        regenerate_token.unwrap_or(false),
      )
      .await?;
    Ok(BrowserBridgeUpdateResponse { snapshot, status })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, enabled, port, max_agent_steps, require_approval_for_sensitive, regenerate_token);
    Err("浏览器伴侣仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn open_browser_extension_dir(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开浏览器扩展目录".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.open_browser_extension_dir().await
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Err("浏览器伴侣仅支持桌面端".to_string())
  }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ImChannelSaveResponse {
  snapshot: ManagerSnapshot,
  statuses: Vec<ImChannelRuntimeStatus>,
}

#[tauri::command]
async fn get_im_channel_statuses(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<Vec<ImChannelRuntimeStatus>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看消息通道状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_im_channel_statuses().await)
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(Vec::new())
  }
}

#[tauri::command]
async fn save_im_channel(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  channel: ImChannelConfig,
) -> Result<ImChannelSaveResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存消息通道配置".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, statuses) = mgr.save_im_channel(&app, channel).await?;
    Ok(ImChannelSaveResponse { snapshot, statuses })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, channel);
    Err("外部消息通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn delete_im_channel(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  channel_id: String,
) -> Result<ImChannelSaveResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除消息通道".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, statuses) = mgr.delete_im_channel(&app, channel_id).await?;
    Ok(ImChannelSaveResponse { snapshot, statuses })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, channel_id);
    Err("外部消息通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn start_wechat_ilink_qr_login(
  webview: tauri::Webview,
  base_url: Option<String>,
) -> Result<ImWechatQrStartResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起微信扫码绑定".to_string());
  }
  #[cfg(desktop)]
  {
    crate::im_channel::start_wechat_qr_login(
      base_url
        .as_deref()
        .unwrap_or(storage::DEFAULT_WECHAT_ILINK_BASE_URL),
    )
    .await
  }
  #[cfg(not(desktop))]
  {
    let _ = base_url;
    Err("微信 iLink 通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn poll_wechat_ilink_qr_login(
  webview: tauri::Webview,
  base_url: Option<String>,
  qrcode: String,
) -> Result<ImWechatQrPollResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以轮询微信扫码状态".to_string());
  }
  #[cfg(desktop)]
  {
    crate::im_channel::poll_wechat_qr_login(
      base_url
        .as_deref()
        .unwrap_or(storage::DEFAULT_WECHAT_ILINK_BASE_URL),
      &qrcode,
    )
    .await
  }
  #[cfg(not(desktop))]
  {
    let _ = (base_url, qrcode);
    Err("微信 iLink 通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_cloud_sync_config(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  sync_passphrase: String,
  auto_sync_enabled: bool,
  auto_pull_on_startup: bool,
  auto_push_on_auth: bool,
  auto_pull_on_resume: bool,
  auto_push_interval_mins: u16,
  auto_include_proxy: bool,
  auto_include_full_config: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置云端自动同步".to_string());
  }
  mgr
    .update_cloud_sync_config(
      &app,
      config,
      &sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_on_auth,
      auto_pull_on_resume,
      auto_push_interval_mins,
      auto_include_proxy,
      auto_include_full_config,
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn export_cloud_sync_config_qr(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  sync_passphrase: String,
  auto_sync_enabled: bool,
  auto_pull_on_startup: bool,
  auto_push_on_auth: bool,
  auto_pull_on_resume: bool,
  auto_push_interval_mins: u16,
  auto_include_proxy: bool,
) -> Result<CloudSyncConfigQrResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以生成云同步配置码".to_string());
  }
  mgr
    .export_cloud_sync_config_qr(
      config,
      sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_on_auth,
      auto_pull_on_resume,
      auto_push_interval_mins,
      auto_include_proxy,
    )
    .await
}

#[tauri::command]
async fn import_cloud_sync_config_uri(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config_uri: String,
  pull_now: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入云同步配置码".to_string());
  }
  mgr
    .import_cloud_sync_config_uri(&app, config_uri, pull_now.unwrap_or(true))
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_webdav_auto_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  sync_passphrase: String,
  auto_sync_enabled: bool,
  auto_pull_on_startup: bool,
  auto_push_interval_mins: u16,
  auto_include_proxy: bool,
  auto_include_full_config: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置 WebDAV 自动同步".to_string());
  }
  mgr
    .update_webdav_auto_sync(
      &app,
      &url,
      &username,
      &password,
      filename.as_deref(),
      &sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_interval_mins,
      auto_include_proxy,
      auto_include_full_config,
    )
    .await
}

#[tauri::command]
async fn export_sync_bundle(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<ExportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出同步备份".to_string());
  }
  mgr
    .export_sync_bundle(
      &app,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn import_sync_bundle(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  bundle_json: String,
  passphrase: String,
  include_proxy: Option<bool>,
  include_full_config: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入同步备份".to_string());
  }
  mgr
    .import_sync_bundle(
      &app,
      bundle_json,
      passphrase,
      include_proxy.unwrap_or(false),
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn start_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  passphrase: Option<String>,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<LanSyncShareInfo, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启局域网同步".to_string());
  }
  mgr
    .start_lan_sync_share(
      &app,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn start_relay_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  relay_url: Option<String>,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<LanSyncShareInfo, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启加密中转同步".to_string());
  }
  mgr
    .start_relay_sync_share(
      &app,
      relay_url,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn stop_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止同步共享".to_string());
  }
  mgr.stop_lan_sync_share(&app).await
}

#[tauri::command]
async fn pull_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  address: String,
  passphrase: String,
  include_proxy: Option<bool>,
  include_full_config: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取局域网同步".to_string());
  }
  mgr
    .pull_lan_sync_share(
      &app,
      address,
      passphrase,
      include_proxy.unwrap_or(false),
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn scan_sync_qr_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ScanQrResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调用扫码同步".to_string());
  }
  mgr.scan_sync_qr_code(&app).await
}

#[tauri::command]
async fn test_cloud_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
) -> Result<CloudSyncTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试云端同步".to_string());
  }
  mgr.test_cloud_sync(&app, config).await
}

#[tauri::command]
async fn push_cloud_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<CloudSyncPushResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以上传云端同步".to_string());
  }
  mgr
    .push_cloud_sync(
      &app,
      config,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn pull_cloud_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  passphrase: String,
  include_proxy: Option<bool>,
  include_full_config: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取云端同步".to_string());
  }
  mgr
    .pull_cloud_sync(
      &app,
      config,
      passphrase,
      include_proxy.unwrap_or(false),
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn self_hosted_sync_auth(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  invite_code: Option<String>,
  turnstile_token: Option<String>,
  sync_passphrase: String,
  is_register: bool,
  sync_realtime_enabled: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以登录自建同步服务".to_string());
  }
  mgr
    .self_hosted_sync_auth(
      &app,
      url,
      username,
      password,
      invite_code,
      turnstile_token,
      sync_passphrase,
      is_register,
      sync_realtime_enabled.unwrap_or(true),
    )
    .await
}

#[tauri::command]
async fn self_hosted_sync_list_devices(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<Vec<self_hosted_sync::SelfHostedDeviceInfo>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看已登录设备".to_string());
  }
  mgr.self_hosted_sync_list_devices(&app).await
}

#[tauri::command]
async fn self_hosted_sync_revoke_device(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  device_id: String,
) -> Result<Vec<self_hosted_sync::SelfHostedDeviceInfo>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以踢出同步设备".to_string());
  }
  mgr.self_hosted_sync_revoke_device(&app, &device_id).await
}

#[tauri::command]
async fn self_hosted_sync_logout(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出自建同步登录".to_string());
  }
  mgr.self_hosted_sync_logout(&app).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn account_auth(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  server_url: Option<String>,
  username: String,
  password: String,
  invite_code: Option<String>,
  turnstile_token: Option<String>,
  is_register: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以登录叠号账号".to_string());
  }
  mgr
    .account_auth(
      &app,
      server_url,
      username,
      password,
      invite_code,
      turnstile_token,
      is_register,
    )
    .await
}

#[tauri::command]
async fn account_refresh_profile(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以刷新账号状态".to_string());
  }
  mgr.account_refresh_profile(&app).await
}

#[tauri::command]
async fn account_list_devices(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<self_hosted_sync::SelfHostedDevicesResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看已登录设备".to_string());
  }
  mgr.account_list_devices(&app).await
}

#[tauri::command]
async fn account_revoke_device(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  device_id: String,
) -> Result<Vec<self_hosted_sync::SelfHostedDeviceInfo>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以踢出登录设备".to_string());
  }
  mgr.account_revoke_device(&app, &device_id).await
}

#[tauri::command]
async fn account_logout(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出叠号账号".to_string());
  }
  mgr.account_logout(&app).await
}

#[tauri::command]
async fn self_hosted_sync_pull_events_now(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取实时消息".to_string());
  }
  mgr.self_hosted_sync_pull_events_now(&app).await
}

#[tauri::command]
async fn test_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
) -> Result<WebDavTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试 WebDAV 同步".to_string());
  }
  mgr
    .test_webdav_sync(&app, url, username, password, filename)
    .await
}

#[tauri::command]
async fn push_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<WebDavPushResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以上传 WebDAV 同步".to_string());
  }
  mgr
    .push_webdav_sync(
      &app,
      url,
      username,
      password,
      filename,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn pull_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  passphrase: String,
  include_proxy: Option<bool>,
  include_full_config: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取 WebDAV 同步".to_string());
  }
  mgr
    .pull_webdav_sync(
      &app,
      url,
      username,
      password,
      filename,
      passphrase,
      include_proxy.unwrap_or(false),
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn select_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换群聊".to_string());
  }
  mgr.select_group_chat(&app, group_id).await
}

#[tauri::command]
async fn create_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  name: String,
  members: Vec<AccountKey>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以创建群聊".to_string());
  }
  mgr.create_group_chat(&app, name, members).await
}

#[tauri::command]
async fn update_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  name: String,
  members: Vec<AccountKey>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以编辑群聊".to_string());
  }
  mgr.update_group_chat(&app, group_id, name, members).await
}

#[tauri::command]
async fn delete_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除群聊".to_string());
  }
  mgr.delete_group_chat(&app, group_id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn send_group_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  content: String,
  target_members: Option<Vec<AccountKey>>,
  auto_channels: Option<Vec<String>>,
  attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
  reply_to_id: Option<String>,
  template_id: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送群聊消息".to_string());
  }
  mgr
    .send_group_message(&app, group_id, content, target_members, auto_channels, attachments, reply_to_id, template_id)
    .await
}

#[tauri::command]
async fn retry_group_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
  resume_commander: Option<bool>,
  force_retry: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重试群聊消息".to_string());
  }
  mgr
    .retry_group_message(
      &app,
      group_id,
      msg_id,
      resume_commander.unwrap_or(false),
      force_retry.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn resolve_group_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
  decision: String,
  input_text: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理群聊授权".to_string());
  }
  mgr
    .resolve_group_approval(&app, group_id, msg_id, decision, input_text)
    .await
}

#[tauri::command]
async fn load_chat_history(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  owner: String,
  before: usize,
) -> Result<Vec<storage::GroupChatMessage>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取历史消息".to_string());
  }
  mgr.load_chat_history(owner, before).await
}

#[tauri::command]
async fn load_cached_media(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  cache_file: String,
) -> Result<CachedMediaPayload, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取媒体缓存".to_string());
  }
  mgr.load_cached_media(&app, cache_file).await
}

#[tauri::command]
async fn save_cached_media_to_downloads(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  cache_file: String,
  suggested_name: Option<String>,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存附件".to_string());
  }
  mgr
    .save_cached_media_to_downloads(&app, cache_file, suggested_name)
    .await
}

#[tauri::command]
async fn save_media_url_to_downloads(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  suggested_name: Option<String>,
  mime_type: Option<String>,
  provider_id: Option<String>,
  account_uuid: Option<String>,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存附件".to_string());
  }
  mgr
    .save_media_url_to_downloads(&app, url, suggested_name, mime_type, provider_id, account_uuid)
    .await
}

#[cfg(desktop)]
const DEFAULT_DESKTOP_WINDOW_WIDTH: f64 = 1360.0;
#[cfg(desktop)]
const DEFAULT_DESKTOP_WINDOW_HEIGHT: f64 = 860.0;

#[cfg(desktop)]
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
struct DesktopWindowState {
  width: f64,
  height: f64,
  #[serde(default)]
  maximized: bool,
}

#[cfg(desktop)]
fn desktop_window_state_path(app_data_dir: &std::path::Path) -> std::path::PathBuf {
  app_data_dir.join("desktop-window-state.json")
}

#[cfg(desktop)]
fn load_desktop_window_state(path: &std::path::Path) -> Option<DesktopWindowState> {
  let raw = std::fs::read_to_string(path).ok()?;
  let st: DesktopWindowState = serde_json::from_str(&raw).ok()?;
  if !st.width.is_finite()
    || !st.height.is_finite()
    || !(760.0..=7680.0).contains(&st.width)
    || !(520.0..=4320.0).contains(&st.height)
  {
    return None;
  }
  Some(st)
}

#[cfg(desktop)]
fn save_desktop_window_state(win: &tauri::Window, path: &std::path::Path) {
  if win.is_minimized().unwrap_or(false) || !win.is_visible().unwrap_or(true) {
    return;
  }
  let maximized = win.is_maximized().unwrap_or(false);
  let state = if maximized {
    let prev = load_desktop_window_state(path);
    DesktopWindowState {
      width: prev.as_ref().map(|s| s.width).unwrap_or(DEFAULT_DESKTOP_WINDOW_WIDTH),
      height: prev.as_ref().map(|s| s.height).unwrap_or(DEFAULT_DESKTOP_WINDOW_HEIGHT),
      maximized: true,
    }
  } else {
    let Ok(size) = win.inner_size() else {
      return;
    };
    let scale = win.scale_factor().unwrap_or(1.0).max(0.5);
    let w = (size.width as f64) / scale;
    let h = (size.height as f64) / scale;
    if !w.is_finite() || !h.is_finite() || w < 760.0 || h < 520.0 {
      return;
    }
    DesktopWindowState {
      width: w.round(),
      height: h.round(),
      maximized: false,
    }
  };
  if let Some(parent) = path.parent() {
    let _ = std::fs::create_dir_all(parent);
  }
  if let Ok(raw) = serde_json::to_string(&state) {
    let _ = std::fs::write(path, raw);
  }
}

fn cleanup_stale_dropped_attachments(app_data_dir: std::path::PathBuf) {
  let dir = app_data_dir.join("dropped_attachments");
  let Ok(entries) = std::fs::read_dir(&dir) else {
    return;
  };
  let now = std::time::SystemTime::now();
  let max_age = std::time::Duration::from_secs(24 * 3600);
  for entry in entries.flatten() {
    let Ok(meta) = entry.metadata() else {
      continue;
    };
    if !meta.is_file() {
      continue;
    }
    let Ok(modified) = meta.modified() else {
      continue;
    };
    if now
      .duration_since(modified)
      .is_ok_and(|age| age > max_age)
    {
      let _ = std::fs::remove_file(entry.path());
    }
  }
}

#[tauri::command]
async fn stage_dropped_attachment_chunk(
  app: AppHandle,
  webview: tauri::Webview,
  upload_id: String,
  file_name: String,
  mime_type: String,
  chunk_base64: String,
  append: bool,
  is_last: bool,
) -> Result<Option<PickedLocalAttachment>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以暂存附件".to_string());
  }
  if upload_id.is_empty()
    || upload_id.len() > 64
    || !upload_id
      .chars()
      .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
  {
    return Err("无效的上传标识".to_string());
  }
  let safe_name = std::path::Path::new(file_name.trim())
    .file_name()
    .and_then(|n| n.to_str())
    .filter(|s| !s.is_empty() && *s != "." && *s != "..")
    .unwrap_or("video.bin")
    .to_string();
  let dir = app
    .path()
    .app_data_dir()
    .map_err(|e| format!("获取应用数据目录失败: {e}"))?
    .join("dropped_attachments");
  std::fs::create_dir_all(&dir).map_err(|e| format!("创建附件暂存目录失败: {e}"))?;
  let target_path = dir.join(format!("{upload_id}_{safe_name}"));
  use base64::Engine as _;
  let bytes = base64::engine::general_purpose::STANDARD
    .decode(chunk_base64.trim())
    .map_err(|e| format!("解码附件分片失败: {e}"))?;
  use std::io::Write;
  let mut file = if append {
    std::fs::OpenOptions::new()
      .create(true)
      .append(true)
      .open(&target_path)
      .map_err(|e| format!("打开暂存附件失败: {e}"))?
  } else {
    std::fs::File::create(&target_path).map_err(|e| format!("创建暂存附件失败: {e}"))?
  };
  let cur_len = file
    .metadata()
    .map_err(|e| format!("读取暂存附件大小失败: {e}"))?
    .len();
  const MAX_STAGED_BYTES: u64 = 500 * 1024 * 1024;
  if cur_len.saturating_add(bytes.len() as u64) > MAX_STAGED_BYTES {
    let _ = std::fs::remove_file(&target_path);
    return Err("拖入文件超过 500MB 上限".to_string());
  }
  file
    .write_all(&bytes)
    .map_err(|e| format!("写入暂存附件失败: {e}"))?;
  let total_size = cur_len.saturating_add(bytes.len() as u64);
  if !is_last {
    return Ok(None);
  }
  let resolved_mime = if mime_type.trim().is_empty() {
    "application/octet-stream".to_string()
  } else {
    mime_type.trim().to_string()
  };
  Ok(Some(PickedLocalAttachment {
    name: safe_name,
    mime_type: resolved_mime,
    size: total_size,
    is_binary: true,
    text_content: None,
    data_base64: None,
    preview_data_url: None,
    local_path: Some(target_path.to_string_lossy().to_string()),
  }))
}

#[tauri::command]
async fn apply_studio_workflow_from_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  mut spec: serde_json::Value,
  auto_run: bool,
) -> Result<serde_json::Value, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以创建工作流".to_string());
  }
  if let Some(obj) = spec.as_object_mut() {
    obj.insert("auto_run".to_string(), serde_json::Value::Bool(auto_run));
  }
  extensions::execute_studio_mcp_tool(
    &app,
    mgr.inner(),
    "diehao_studio_create_workflow",
    &spec,
  )
  .await
}

#[tauri::command]
async fn sync_group_message_reply(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以同步群聊回复".to_string());
  }
  mgr.sync_group_message_reply(&app, group_id, msg_id).await
}

#[tauri::command]
async fn clear_group_messages(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以清空群聊记录".to_string());
  }
  mgr.clear_group_messages(group_id).await
}

#[tauri::command]
async fn start_group_new_topic(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  keep_shared_context: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启新话题".to_string());
  }
  mgr.start_group_new_topic(group_id, keep_shared_context).await
}

#[tauri::command]
async fn update_group_knowledge(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  shared_context: String,
  shared_skills: Vec<GroupSharedSkill>,
  member_roles: Vec<GroupMemberRole>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存群聊知识配置".to_string());
  }
  let snap = mgr
    .update_group_knowledge(group_id.clone(), shared_context, shared_skills, member_roles)
    .await?;
  mgr.enqueue_group_upsert_by_id(&app, &group_id).await;
  Ok(snap)
}

#[tauri::command]
async fn append_group_shared_context(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  snippet: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以沉淀群聊上下文".to_string());
  }
  let snap = mgr
    .append_group_shared_context(group_id.clone(), snippet)
    .await?;
  mgr.enqueue_group_upsert_by_id(&app, &group_id).await;
  Ok(snap)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn upsert_external_agent(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  kind: ExternalAgentKind,
  name: String,
  base_url: String,
  api_key: String,
  model: String,
  command: String,
  args: Vec<String>,
  workdir: Option<String>,
  provider_preset: Option<String>,
  supports_vision: Option<bool>,
  enable_computer_use: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理 API / CLI 成员".to_string());
  }
  let res = mgr
    .upsert_external_agent(
      id,
      kind,
      name,
      base_url,
      api_key,
      model,
      command,
      args,
      workdir,
      provider_preset,
      supports_vision,
      enable_computer_use,
    )
    .await?;
  mgr.push_local_host_presence(&app).await;
  Ok(res)
}

#[tauri::command]
async fn fetch_openai_models(
  webview: tauri::Webview,
  base_url: String,
  api_key: String,
) -> Result<Vec<String>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取模型列表".to_string());
  }
  group_transport::fetch_openai_models(&base_url, &api_key).await
}

#[tauri::command]
async fn check_desktop_control_permissions(
  webview: tauri::Webview,
) -> Result<desktop_tools::DesktopPermissionStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以检查桌面控制权限".to_string());
  }
  Ok(desktop_tools::check_permissions())
}

#[tauri::command]
async fn get_desktop_queue_status(
  webview: tauri::Webview,
) -> Result<desktop_tools::DesktopQueueStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看控制队列状态".to_string());
  }
  Ok(desktop_tools::get_desktop_queue_status())
}

#[tauri::command]
async fn open_desktop_permission_settings(
  webview: tauri::Webview,
  kind: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开权限设置".to_string());
  }
  desktop_tools::open_permission_settings(&kind)
}

#[tauri::command]
async fn update_computer_use_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  settings: ComputerUseSettings,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改桌面控制设置".to_string());
  }
  mgr.update_computer_use_settings(&app, settings).await
}

#[tauri::command]
async fn stop_desktop_control(
  app: AppHandle,
  webview: tauri::Webview,
) -> Result<(), String> {
  use tauri::Emitter;

  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止桌面控制".to_string());
  }
  desktop_tools::trigger_emergency_stop();
  let _ = app.emit(
    "desktop-control-progress",
    desktop_tools::DesktopControlProgress {
      active: false,
      step: 0,
      max_steps: 0,
      action: "已手动停止".to_string(),
      target_name: String::new(),
    },
  );
  Ok(())
}

#[tauri::command]
async fn resolve_desktop_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  approval_id: String,
  decision: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理桌面控制审批".to_string());
  }
  mgr
    .resolve_desktop_approval_by_id(&app, &approval_id, &decision)
    .await
}

#[tauri::command]
async fn delete_external_agent(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除 API / CLI 成员".to_string());
  }
  let res = mgr.delete_external_agent(id).await?;
  mgr.push_local_host_presence(&app).await;
  Ok(res)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_group_workflow(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  workflow_mode: GroupWorkflowMode,
  max_relay_hops: u8,
  commander: Option<AccountKey>,
  cross_member_context: Option<bool>,
  allow_relay_return: Option<bool>,
  max_revisits_per_member: Option<u8>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改协作模式".to_string());
  }
  mgr
    .update_group_workflow(
      group_id,
      workflow_mode,
      max_relay_hops,
      commander,
      cross_member_context,
      allow_relay_return,
      max_revisits_per_member,
    )
    .await
}

#[tauri::command]
async fn stop_group_relay(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止群聊接力".to_string());
  }
  mgr.stop_group_relay(&app, group_id).await
}

#[tauri::command]
async fn reset_group_thread_binding(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  member: AccountKey,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重置成员绑定会话".to_string());
  }
  mgr.reset_group_thread_binding(group_id, member).await
}

#[tauri::command]
async fn get_site_adapters(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看站点适配规则".to_string());
  }
  Ok(mgr.get_site_adapters().await)
}

#[tauri::command]
async fn save_site_adapter_overrides(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  raw_json: String,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存站点适配规则".to_string());
  }
  mgr.save_site_adapter_overrides(raw_json).await
}

#[tauri::command]
async fn reset_site_adapter_overrides(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重置站点适配规则".to_string());
  }
  mgr.reset_site_adapter_overrides().await
}

#[tauri::command]
async fn check_for_updates(app: AppHandle) -> Result<UpdateCheckResult, String> {
  updater::check_for_updates(&app).await
}

#[tauri::command]
async fn download_and_install_update(
  app: AppHandle,
  request: InstallUpdateRequest,
) -> Result<InstallUpdateOutcome, String> {
  updater::download_and_install_update(&app, request).await
}

#[tauri::command]
async fn apply_frontend_hot_update(_app: AppHandle) -> Result<InstallUpdateOutcome, String> {
  // AgentOS fork：禁用前端热更新（远程下发界面代码通道），见 docs/安全审计-账号泄露与远程控制.md
  Err("前端热更新已在此 fork 中禁用".to_string())
}

#[tauri::command]
async fn rollback_frontend_hot_update(app: AppHandle) -> Result<(), String> {
  hot_update::rollback_frontend_hot_update(&app)
}

#[tauri::command]
async fn open_external_url(app: AppHandle, url: String) -> Result<(), String> {
  updater::open_external_url(&app, &url).await
}

#[tauri::command]
async fn get_community_qr(force: Option<bool>) -> Result<updater::CommunityQrInfo, String> {
  updater::fetch_community_qr(force.unwrap_or(false)).await
}

#[tauri::command]
async fn get_special_thanks(force: Option<bool>) -> Result<updater::SpecialThanksInfo, String> {
  updater::fetch_special_thanks(force.unwrap_or(false)).await
}

#[tauri::command]
async fn get_sponsors(
  manager: State<'_, Arc<SessionManager>>,
  force: Option<bool>,
) -> Result<welfare::SponsorsPayload, String> {
  Ok(manager.get_sponsors(force.unwrap_or(false)).await)
}

#[tauri::command]
async fn get_current_lottery(
  manager: State<'_, Arc<SessionManager>>,
  force: Option<bool>,
) -> Result<welfare::LotteryCurrentPayload, String> {
  Ok(manager.get_current_lottery(force.unwrap_or(false)).await)
}

#[tauri::command]
async fn get_my_wins(
  manager: State<'_, Arc<SessionManager>>,
) -> Result<welfare::MyWinsPayload, String> {
  Ok(manager.get_my_wins().await)
}

#[tauri::command]
async fn claim_lottery_win(
  manager: State<'_, Arc<SessionManager>>,
  win_id: String,
) -> Result<welfare::LotteryWinItem, String> {
  manager.claim_lottery_win(win_id).await
}

#[tauri::command]
async fn join_lottery(
  manager: State<'_, Arc<SessionManager>>,
  round_id: Option<String>,
) -> Result<welfare::LotteryJoinResult, String> {
  manager.join_lottery(round_id).await
}

#[tauri::command]
async fn get_server_turnstile_config(
  manager: State<'_, Arc<SessionManager>>,
  server_url: Option<String>,
) -> Result<welfare::TurnstilePublicConfig, String> {
  manager.get_server_turnstile_config(server_url).await
}

#[tauri::command]
async fn send_account_email_code(
  manager: State<'_, Arc<SessionManager>>,
  email: String,
  turnstile_token: Option<String>,
) -> Result<String, String> {
  manager.send_account_email_code(email, turnstile_token).await
}

#[tauri::command]
async fn bind_account_email(
  manager: State<'_, Arc<SessionManager>>,
  email: String,
  code: String,
) -> Result<String, String> {
  manager.bind_account_email(email, code).await
}

#[tauri::command]
async fn window_control(
  app: AppHandle,
  webview: tauri::Webview,
  action: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以控制主窗口".to_string());
  }
  #[cfg(desktop)]
  {
    let Some(win) = app.get_window("main") else {
      return Ok(());
    };
    match action.as_str() {
      "start_dragging" => {
        win.start_dragging().map_err(|e| format!("窗口拖拽失败: {e}"))?;
      }
      "minimize" => {
        win.minimize().map_err(|e| format!("最小化失败: {e}"))?;
      }
      "toggle_maximize" => {
        let max = win.is_maximized().unwrap_or(false);
        if max {
          win.unmaximize().map_err(|e| format!("还原窗口失败: {e}"))?;
        } else {
          win.maximize().map_err(|e| format!("最大化失败: {e}"))?;
        }
      }
      "close" => {
        win.close().map_err(|e| format!("关闭窗口失败: {e}"))?;
      }
      _ => {}
    }
  }
  #[cfg(not(desktop))]
  let _ = (app, action);
  Ok(())
}

#[cfg(desktop)]
fn resolve_default_app_data_dir() -> Option<std::path::PathBuf> {
  #[cfg(target_os = "macos")]
  {
    return std::env::var_os("HOME").map(|home| {
      std::path::PathBuf::from(home)
        .join("Library")
        .join("Application Support")
        .join("com.agentos.desktop")
    });
  }
  #[cfg(windows)]
  {
    return std::env::var_os("APPDATA")
      .map(|appdata| std::path::PathBuf::from(appdata).join("com.agentos.desktop"));
  }
  #[cfg(all(not(target_os = "macos"), not(windows)))]
  {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
      return Some(std::path::PathBuf::from(xdg).join("com.agentos.desktop"));
    }
    std::env::var_os("HOME").map(|home| {
      std::path::PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("com.agentos.desktop")
    })
  }
}

#[cfg(desktop)]
fn extract_cue_callback_arg<I, S>(args: I) -> Option<String>
where
  I: IntoIterator<Item = S>,
  S: AsRef<str>,
{
  let mut iter = args.into_iter();
  while let Some(arg) = iter.next() {
    let s = arg.as_ref().trim();
    if s == "--cue-callback" {
      if let Some(next) = iter.next() {
        let val = next.as_ref().trim();
        if !val.is_empty() {
          return Some(val.to_string());
        }
      }
    } else if s.starts_with("cuedev://") || s.starts_with("cue://") {
      return Some(s.to_string());
    }
  }
  None
}

#[cfg(desktop)]
fn try_forward_cue_callback_from_cli() -> bool {
  use std::io::{Read, Write};

  let Some(raw_url) = extract_cue_callback_arg(std::env::args().skip(1)) else {
    return false;
  };
  let Some(app_data_dir) = resolve_default_app_data_dir() else {
    return true;
  };
  let Ok(port_raw) = std::fs::read_to_string(app_data_dir.join("cue-callback-port")) else {
    return true;
  };
  let Ok(port) = port_raw.trim().parse::<u16>() else {
    return true;
  };
  let query = url::form_urlencoded::Serializer::new(String::new())
    .append_pair("url", &raw_url)
    .finish();
  let mut stream_opt = std::net::TcpStream::connect(("127.0.0.1", port)).ok();
  if stream_opt.is_none() {
    std::thread::sleep(std::time::Duration::from_millis(150));
    stream_opt = std::net::TcpStream::connect(("127.0.0.1", port)).ok();
  }
  if let Some(mut stream) = stream_opt {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(3)));
    let req = format!(
      "GET /cue-callback?{query} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(req.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut resp = [0u8; 256];
    let _ = stream.read(&mut resp);
  }
  true
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
  let _ = crate::platform::default_rustls_crypto_provider().install_default();
  #[cfg(desktop)]
  if try_forward_cue_callback_from_cli() {
    return;
  }

  let _tokio_runtime = tokio::runtime::Builder::new_multi_thread()
    .enable_all()
    .thread_stack_size(8 * 1024 * 1024)
    .build()
    .ok()
    .inspect(|rt| {
      tauri::async_runtime::set(rt.handle().clone());
    });

  let builder = tauri::Builder::default();

  let builder = builder.register_uri_scheme_protocol("hotdist", |ctx, req| {
    if ctx.webview_label() != "manager" {
      return tauri::http::Response::builder()
        .status(403)
        .body(Vec::new())
        .expect("static 403 response");
    }
    let dir = match ctx.app_handle().path().app_data_dir() {
      Ok(d) => d,
      Err(_) => {
        return tauri::http::Response::builder()
          .status(404)
          .body(Vec::new())
          .expect("static 404 response");
      }
    };
    hot_update::serve_hotdist_request(&dir, req.uri().path())
  });

  #[cfg(desktop)]
  let builder = builder.register_uri_scheme_protocol("musespace", |_ctx, req| {
    let raw_path = req.uri().path();
    let token = raw_path.strip_prefix("/preview/").unwrap_or("").trim();
    if let Some(html) = protocol_muse::lookup_muse_space_preview_html(token) {
      tauri::http::Response::builder()
        .status(200)
        .header("Content-Type", "text/html; charset=utf-8")
        .header("Cache-Control", "no-store")
        .header(
          "Content-Security-Policy",
          "default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' https: data: blob:; style-src 'unsafe-inline' https: data: blob:; img-src https: data: blob:; font-src https: data: blob:; media-src https: data: blob:; connect-src https: data: blob:; frame-src 'none'; form-action 'none'; base-uri 'none';",
        )
        .body(html.into_bytes())
        .unwrap_or_else(|_| {
          tauri::http::Response::builder()
            .status(500)
            .body(b"preview response error".to_vec())
            .expect("static response")
        })
    } else {
      tauri::http::Response::builder()
        .status(404)
        .header("Content-Type", "text/plain; charset=utf-8")
        .body(b"Muse Space preview not found".to_vec())
        .expect("static 404 response")
    }
  });

  #[cfg(desktop)]
  let builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
    if let Some(cb_url) = extract_cue_callback_arg(args.iter().map(|s| s.as_str())) {
      if let Some(mgr) = app.try_state::<Arc<SessionManager>>() {
        let mgr_cb = Arc::clone(&mgr);
        let app_cb = app.clone();
        tauri::async_runtime::spawn(async move {
          mgr_cb.handle_cue_desktop_callback(&app_cb, &cb_url).await;
        });
      }
    }
    if let Some(win) = app.get_window("main") {
      let _ = win.unminimize();
      let _ = win.show();
      let _ = win.set_focus();
    }
  }));

  let builder = builder.plugin(tauri_plugin_notification::init());

  #[cfg(desktop)]
  let builder = builder
    .plugin(tauri_plugin_global_shortcut::Builder::new().build())
    .plugin(tauri_plugin_dialog::init());

  #[cfg(mobile)]
  let builder = builder.plugin(platform::mobile::init());

  let builder = extensions::register_plugins(builder);

  builder
    .setup(|app| {
      let app_data_dir = app.path().app_data_dir()?;
      let cleanup_dir = app_data_dir.clone();
      #[cfg(desktop)]
      let win_state_path = desktop_window_state_path(&app_data_dir);
      std::thread::spawn(move || cleanup_stale_dropped_attachments(cleanup_dir));
      let session_mgr = Arc::new(SessionManager::new(app_data_dir));
      app.manage(Arc::clone(&session_mgr));

      #[cfg(desktop)]
      {
        use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
        use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

        let toggle_item = MenuItem::with_id(app, "tray_toggle", "显示 / 隐藏窗口", true, None::<&str>)?;
        let sep_item = PredefinedMenuItem::separator(app)?;
        let quit_item = MenuItem::with_id(app, "tray_quit", "退出叠号", true, None::<&str>)?;
        let tray_menu = Menu::with_items(app, &[&toggle_item, &sep_item, &quit_item])?;
        let tray_icon = match app.default_window_icon().cloned() {
          Some(icon) => icon,
          None => tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png"))?,
        };
        let win_state_path_tray = win_state_path.clone();
        let _tray = TrayIconBuilder::with_id("main-tray")
          .icon(tray_icon)
          .menu(&tray_menu)
          .tooltip("叠号 · AI 助手账号切换器")
          .show_menu_on_left_click(false)
          .on_menu_event(move |app_handle, event| match event.id().as_ref() {
            "tray_toggle" => SessionManager::toggle_main_window(app_handle),
            "tray_quit" => {
              if let Some(win) = app_handle.get_window("main") {
                save_desktop_window_state(&win, &win_state_path_tray);
              }
              QUIT_REQUESTED.store(true, Ordering::SeqCst);
              app_handle.exit(0);
            }
            _ => {}
          })
          .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
              button: MouseButton::Left,
              button_state: MouseButtonState::Up,
              ..
            } = event
            {
              SessionManager::toggle_main_window(tray.app_handle());
            }
          })
          .build(app)?;
        app.manage(TrayItems {
          toggle: toggle_item,
          quit: quit_item,
        });
        SessionManager::register_desktop_stop_shortcut(app.handle());

        let saved_win_state = load_desktop_window_state(&win_state_path);
        let init_win_w = saved_win_state
          .as_ref()
          .map(|s| s.width)
          .unwrap_or(DEFAULT_DESKTOP_WINDOW_WIDTH);
        let init_win_h = saved_win_state
          .as_ref()
          .map(|s| s.height)
          .unwrap_or(DEFAULT_DESKTOP_WINDOW_HEIGHT);
        let restore_maximized = saved_win_state.as_ref().is_some_and(|s| s.maximized);

        let main_window_builder = tauri::window::WindowBuilder::new(app, "main")
          .title(APP_TITLE)
          .inner_size(init_win_w, init_win_h)
          .min_inner_size(760.0, 520.0);
        #[cfg(target_os = "macos")]
        let main_window_builder = main_window_builder
          .title_bar_style(tauri::TitleBarStyle::Overlay)
          .hidden_title(true);
        #[cfg(windows)]
        let main_window_builder = main_window_builder.decorations(false);
        let main_window = main_window_builder.build()?;
        if let Some(monitor) = main_window
          .current_monitor()
          .ok()
          .flatten()
          .or_else(|| main_window.primary_monitor().ok().flatten())
        {
          let scale = monitor.scale_factor().max(0.5);
          let wa = monitor.work_area();
          let wa_w = (wa.size.width as f64) / scale;
          let wa_h = (wa.size.height as f64) / scale;
          if wa_w > 100.0 && wa_h > 100.0 {
            let cur_w = main_window
              .inner_size()
              .ok()
              .map(|s| (s.width as f64) / scale)
              .unwrap_or(init_win_w);
            let cur_h = main_window
              .inner_size()
              .ok()
              .map(|s| (s.height as f64) / scale)
              .unwrap_or(init_win_h);
            let max_w = (wa_w - 16.0).max(wa_w.min(760.0)).min(wa_w);
            let max_h = (wa_h - 16.0).max(wa_h.min(520.0)).min(wa_h);
            let target_w = cur_w.min(max_w).max(1.0);
            let target_h = cur_h.min(max_h).max(1.0);
            let shrunk = target_w + 1.0 < cur_w || target_h + 1.0 < cur_h;
            if shrunk {
              let _ = main_window.set_size(tauri::LogicalSize::new(target_w, target_h));
            }
            let target_phys_w = (target_w * scale).round() as i32;
            let target_phys_h = (target_h * scale).round() as i32;
            let pos_x = wa.position.x + ((wa.size.width as i32 - target_phys_w) / 2).max(0);
            let pos_y = wa.position.y + ((wa.size.height as i32 - target_phys_h) / 2).max(0);
            if shrunk || cfg!(windows) {
              let _ = main_window.set_position(tauri::PhysicalPosition::new(pos_x, pos_y));
            }
          }
        }
        let initial_zoom = session_mgr.ui_zoom_factor();
        #[cfg(target_os = "macos")]
        platform::position_macos_traffic_lights(
          &main_window,
          28.0 * initial_zoom,
          39.0 * initial_zoom,
        );

        #[cfg(windows)]
        let win_wv_base_dir = app
          .path()
          .app_local_data_dir()
          .or_else(|_| app.path().app_data_dir())?;
        #[cfg(windows)]
        let win_use_sw = platform::windows_manager_should_use_sw_render(&win_wv_base_dir);
        #[cfg(windows)]
        let win_sw_flag_path = platform::windows_manager_sw_flag_path(&win_wv_base_dir);

        let build_manager_wv = |#[allow(unused_variables)] sw_mode: bool| {
          let builder =
            tauri::webview::WebviewBuilder::new("manager", tauri::WebviewUrl::App("index.html".into()))
              .disable_drag_drop_handler()
              .on_navigation(|url| {
                url.as_str() == "about:blank"
                  || url.as_str() == "about:srcdoc"
                  || url.scheme() == "tauri"
                  || url.scheme() == "musespace"
                  || url.domain() == Some("tauri.localhost")
                  || url.domain() == Some("musespace.localhost")
                  || (cfg!(dev) && url.host_str() == Some("localhost"))
              });
          #[cfg(windows)]
          let builder = {
            let args = platform::windows_manager_webview_args(sw_mode);
            if sw_mode {
              let wv_dir = win_wv_base_dir.join("manager-webview2-safe");
              let _ = std::fs::create_dir_all(&wv_dir);
              builder
                .data_directory(wv_dir)
                .additional_browser_args(&args)
                .initialization_script("window.__maamForcePerfMode = true;")
            } else {
              builder.additional_browser_args(&args)
            }
          };
          builder
        };

        #[cfg(windows)]
        let init_child_size: tauri::Size = main_window
          .inner_size()
          .ok()
          .filter(|s| s.width > 0 && s.height > 0)
          .map(Into::into)
          .unwrap_or_else(|| tauri::LogicalSize::new(1240.0, 800.0).into());

        #[cfg(windows)]
        let (win_in_sw, _manager_wv) = match main_window.add_child(
          build_manager_wv(win_use_sw),
          tauri::PhysicalPosition::new(0, 0),
          init_child_size,
        ) {
          Ok(wv) => (win_use_sw, wv),
          Err(_) if !win_use_sw => {
            if let Some(parent) = win_sw_flag_path.parent() {
              let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&win_sw_flag_path, b"1");
            (
              true,
              main_window.add_child(
                build_manager_wv(true),
                tauri::PhysicalPosition::new(0, 0),
                init_child_size,
              )?,
            )
          }
          Err(err) => return Err(err.into()),
        };
        #[cfg(not(windows))]
        let _manager_wv = main_window.add_child(
          build_manager_wv(false),
          tauri::LogicalPosition::new(0.0, 0.0),
          main_window
            .inner_size()
            .ok()
            .filter(|s| s.width > 0 && s.height > 0)
            .map(|s| {
              let sc = main_window.scale_factor().unwrap_or(1.0).max(0.5);
              tauri::LogicalSize::new((s.width as f64) / sc, (s.height as f64) / sc)
            })
            .unwrap_or_else(|| tauri::LogicalSize::new(1240.0, 800.0)),
        )?;
        #[cfg(windows)]
        {
          let sw_recreate_started = Arc::new(AtomicBool::new(win_in_sw));
          let trigger_sw_recreate: Arc<dyn Fn() + Send + Sync> = {
            let app_rec = app.handle().clone();
            let mgr_rec = Arc::clone(&session_mgr);
            let wv_base_rec = win_wv_base_dir.clone();
            let sw_flag_rec = win_sw_flag_path.clone();
            let gate_rec = Arc::clone(&sw_recreate_started);
            Arc::new(move || {
              if gate_rec.swap(true, Ordering::SeqCst) {
                return;
              }
              let app_inner = app_rec.clone();
              let mgr_inner = Arc::clone(&mgr_rec);
              let wv_base_inner = wv_base_rec.clone();
              let sw_flag_inner = sw_flag_rec.clone();
              tauri::async_runtime::spawn(async move {
                if let Some(parent) = sw_flag_inner.parent() {
                  let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(&sw_flag_inner, b"1");
                if let Some(old_wv) = app_inner.get_webview("manager") {
                  let _ = old_wv.close();
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                let Some(win) = app_inner.get_window("main") else {
                  return;
                };
                let size: tauri::Size = win
                  .inner_size()
                  .ok()
                  .filter(|s| s.width > 0 && s.height > 0)
                  .map(Into::into)
                  .unwrap_or_else(|| tauri::LogicalSize::new(1240.0, 800.0).into());
                let safe_dir = wv_base_inner.join("manager-webview2-safe");
                let _ = std::fs::create_dir_all(&safe_dir);
                let safe_args = platform::windows_manager_webview_args(true);
                let safe_builder =
                  tauri::webview::WebviewBuilder::new("manager", tauri::WebviewUrl::App("index.html".into()))
                    .disable_drag_drop_handler()
                    .data_directory(safe_dir)
                    .additional_browser_args(&safe_args)
                    .initialization_script("window.__maamForcePerfMode = true;")
                    .on_navigation(|url| {
                      url.as_str() == "about:blank"
                        || url.as_str() == "about:srcdoc"
                        || url.scheme() == "tauri"
                        || url.scheme() == "musespace"
                        || url.domain() == Some("tauri.localhost")
                        || url.domain() == Some("musespace.localhost")
                        || (cfg!(dev) && url.host_str() == Some("localhost"))
                    });
                if let Ok(new_wv) = win.add_child(
                  safe_builder,
                  tauri::PhysicalPosition::new(0, 0),
                  size,
                ) {
                  platform::configure_windows_manager_webview_background(&new_wv);
                  platform::lock_windows_manager_webview_zoom(&new_wv, mgr_inner.ui_zoom_factor());
                  platform::attach_windows_manager_recovery(&new_wv, sw_flag_inner, None);
                  mgr_inner.recompute_desktop_bounds(&app_inner).await;
                }
              });
            })
          };

          platform::configure_windows_manager_webview_background(&_manager_wv);
          platform::lock_windows_manager_webview_zoom(&_manager_wv, initial_zoom);
          platform::attach_windows_manager_recovery(
            &_manager_wv,
            win_sw_flag_path.clone(),
            if win_in_sw {
              None
            } else {
              Some(Arc::clone(&trigger_sw_recreate))
            },
          );
          let app_wd = app.handle().clone();
          let mgr_wd = Arc::clone(&session_mgr);
          let trigger_wd = Arc::clone(&trigger_sw_recreate);
          tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(12)).await;
            if MANAGER_UI_MOUNTED.load(Ordering::SeqCst) {
              return;
            }
            mgr_wd.recompute_desktop_bounds(&app_wd).await;
            if let Some(wv) = app_wd.get_webview("manager") {
              platform::force_show_and_reload_windows_webview(&wv);
            }
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            if MANAGER_UI_MOUNTED.load(Ordering::SeqCst) {
              return;
            }
            if let Some(win) = app_wd.get_window("main") {
              if win.is_minimized().unwrap_or(false) || !win.is_visible().unwrap_or(true) {
                return;
              }
            }
            trigger_wd();
          });
        }
        #[cfg(not(windows))]
        let _ = _manager_wv.set_zoom(initial_zoom);

        platform::focus_desktop_webview(&_manager_wv);

        if restore_maximized {
          let _ = main_window.maximize();
        }

        let app_for_resize = app.handle().clone();
        let mgr_for_resize = Arc::clone(&session_mgr);
        let resize_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let save_win_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let win_state_path_evt = win_state_path.clone();
        main_window.on_window_event(move |event| match event {
          tauri::WindowEvent::Resized(_)
          | tauri::WindowEvent::ScaleFactorChanged { .. } => {
            #[cfg(target_os = "macos")]
            if let Some(win) = app_for_resize.get_window("main") {
              let z = mgr_for_resize.ui_zoom_factor();
              platform::position_macos_traffic_lights(&win, 28.0 * z, 39.0 * z);
            }
            let seq = resize_seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
            let seq_ref = Arc::clone(&resize_seq);
            let app_inner = app_for_resize.clone();
            let mgr_inner = Arc::clone(&mgr_for_resize);
            tauri::async_runtime::spawn(async move {
              tokio::time::sleep(std::time::Duration::from_millis(16)).await;
              if seq_ref.load(Ordering::SeqCst) == seq {
                mgr_inner.recompute_desktop_bounds(&app_inner).await;
              }
            });
            let save_seq = save_win_seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
            let save_seq_ref = Arc::clone(&save_win_seq);
            let app_save = app_for_resize.clone();
            let path_save = win_state_path_evt.clone();
            tauri::async_runtime::spawn(async move {
              tokio::time::sleep(std::time::Duration::from_millis(400)).await;
              if save_seq_ref.load(Ordering::SeqCst) == save_seq {
                if let Some(win) = app_save.get_window("main") {
                  save_desktop_window_state(&win, &path_save);
                }
              }
            });
          }
          tauri::WindowEvent::Focused(focused) => {
            mgr_for_resize.set_main_window_focused(*focused);
            #[cfg(target_os = "macos")]
            if let Some(win) = app_for_resize.get_window("main") {
              let z = mgr_for_resize.ui_zoom_factor();
              platform::position_macos_traffic_lights(&win, 28.0 * z, 39.0 * z);
            }
            if *focused {
              let app_inner = app_for_resize.clone();
              let mgr_inner = Arc::clone(&mgr_for_resize);
              tauri::async_runtime::spawn(async move {
                mgr_inner.recompute_desktop_bounds(&app_inner).await;
                mgr_inner.trigger_silent_sync(&app_inner, false).await;
                mgr_inner.trigger_cloud_pull_on_resume(&app_inner, 60_000);
              });
            }
          }
          tauri::WindowEvent::CloseRequested { api, .. } => {
            if let Some(win) = app_for_resize.get_window("main") {
              save_desktop_window_state(&win, &win_state_path_evt);
            }
            mgr_for_resize.trigger_telemetry_flush();
            if !QUIT_REQUESTED.load(Ordering::SeqCst) && mgr_for_resize.minimize_to_tray_enabled() {
              api.prevent_close();
              mgr_for_resize.set_main_window_focused(false);
              if let Some(win) = app_for_resize.get_window("main") {
                let _ = win.hide();
              }
            }
          }
          _ => {}
        });
      }

      #[cfg(mobile)]
      {
        let _ = APP_TITLE;
        let mobile_wv = tauri::WebviewWindowBuilder::new(
          app,
          "manager",
          tauri::WebviewUrl::App("index.html".into()),
        )
        .build()?;
        #[cfg(target_os = "ios")]
        let _ = mobile_wv.set_zoom(session_mgr.ui_zoom_factor());
        let app_for_mobile = app.handle().clone();
        let mgr_for_mobile = Arc::clone(&session_mgr);
        mobile_wv.on_window_event(move |event| {
          if let tauri::WindowEvent::Focused(true) = event {
            mgr_for_mobile.trigger_cloud_pull_on_resume(&app_for_mobile, 60_000);
          }
        });
      }

      {
        use tauri::Emitter;
        use tauri_plugin_notification::NotificationExt;
        let app_notif = app.handle().clone();
        let mgr_notif = Arc::clone(&session_mgr);
        let _ = app.notification().on_action(move |performed| {
          if performed.action_id() == "dismiss" {
            return;
          }
          #[cfg(desktop)]
          if let Some(win) = app_notif.get_window("main") {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
          }
          if let Some(notif_id) = performed.notification().map(|n| n.id()) {
            if let Some(target) = mgr_notif.take_notification_target(notif_id) {
              let _ = app_notif.emit("notification-open-target", &target);
            }
          }
        });
      }

      let app_for_boot = app.handle().clone();
      let mgr_for_boot = Arc::clone(&session_mgr);
      #[cfg(desktop)]
      if matches!(
        std::env::var("MAAM_PROTOCOL_SMOKE_TEST").as_deref(),
        Ok("1") | Ok("cue")
      ) {
        let app_smoke = app.handle().clone();
        let mgr_smoke = Arc::clone(&session_mgr);
        tauri::async_runtime::spawn(async move {
          mgr_smoke.run_protocol_smoke_test(&app_smoke).await;
        });
      }
      if site_adapters::has_server_configured() {
        let adapters_dir = app.path().app_data_dir()?;
        tauri::async_runtime::spawn(async move {
          site_adapters::sync_remote_adapters(adapters_dir).await;
        });
      }
      session_mgr.start_observability_loop();
      tauri::async_runtime::spawn(async move {
        mgr_for_boot.run_startup_tasks(&app_for_boot).await;
      });

      Ok(())
    })
    .invoke_handler(tauri::generate_handler![
      get_manager_state,
      mark_manager_ui_painted,
      select_provider,
      add_account,
      rename_account,
      test_account_proxy,
      update_relay_proxy_settings,
      fetch_subscription_nodes,
      save_proxy_pool,
      rotate_account_proxy_session,
      delete_proxy_pool,
      test_proxy_pool,
      check_accounts_proxy_health,
      copy_account_cookie,
      import_account_cookies,
      start_cue_browser_login,
      import_cue_token_or_cookies,
      refresh_cue_account_status,
      sync_cue_agents,
      select_cue_agent,
      save_cue_custom_role,
      delete_cue_custom_role,
      logout_cue_account,
      start_xiaodou_qr_login,
      poll_xiaodou_qr_login,
      logout_xiaodou_account,
      start_dot_browser_login,
      cancel_dot_browser_login,
      complete_dot_oauth_callback,
      logout_dot_account,
      start_gemini_browser_login,
      cancel_gemini_browser_login,
      send_xiaodou_sms_code,
      login_xiaodou_sms_code,
      open_xiaodou_sso_login,
      check_xiaodou_login_status,
      cancel_cue_browser_waiting,
      reopen_hark_browser_login,
      cancel_hark_browser_waiting,
      send_cue_direct_message,
      clear_cue_direct_chat,
      set_account_lightweight_chat,
      prewarm_account,
      batch_set_lightweight_chat,
      send_direct_message,
      resolve_direct_approval,
      clear_direct_chat,
      cancel_direct_message,
      retry_direct_message,
      export_chat_markdown,
      set_protocol_capture_enabled,
      export_protocol_capture,
      remove_account,
      reorder_accounts,
      reorder_providers,
      reorder_group_chats,
      reload_account,
      clear_account_data,
      reveal_downloaded_file,
      pick_download_directory,
      switch_account,
      set_modal_active,
      focus_manager_webview,
      open_muse_network_url,
      set_ui_zoom,
      set_desktop_drawer_open,
      set_desktop_left_pane_width,
      set_app_theme,
      set_app_language,
      open_official_site,
      resolve_uuid_conflict,
      dismiss_notice,
      trigger_quota_sync,
      update_app_settings,
      translate_text,
      test_reply_notification,
      switch_direct_chat_topic,
      delete_direct_chat_topic,
      save_prompt_template,
      delete_prompt_template,
      upsert_note,
      delete_note,
      export_note_markdown,
      set_ai_note_access,
      resolve_ai_note_action,
      undo_ai_note_action,
      add_custom_provider,
      delete_custom_provider,
      update_webdav_auto_sync,
      update_cloud_sync_config,
      export_cloud_sync_config_qr,
      import_cloud_sync_config_uri,
      select_group_chat,
      create_group_chat,
      update_group_chat,
      delete_group_chat,
      send_group_message,
      retry_group_message,
      resolve_group_approval,
      load_cached_media,
      load_chat_history,
      save_cached_media_to_downloads,
      save_media_url_to_downloads,
      stage_dropped_attachment_chunk,
      apply_studio_workflow_from_chat,
      sync_group_message_reply,
      clear_group_messages,
      start_group_new_topic,
      update_group_knowledge,
      append_group_shared_context,
      upsert_external_agent,
      delete_external_agent,
      fetch_openai_models,
      check_desktop_control_permissions,
      get_desktop_queue_status,
      open_desktop_permission_settings,
      update_computer_use_settings,
      stop_desktop_control,
      resolve_desktop_approval,
      get_local_mcp_status,
      update_local_mcp_server,
      upsert_mcp_server,
      delete_mcp_server,
      test_mcp_server,
      pick_local_attachment_files,
      read_clipboard_image,
      convert_heic_to_jpeg,
      update_group_workflow,
      stop_group_relay,
      reset_group_thread_binding,
      get_site_adapters,
      save_site_adapter_overrides,
      reset_site_adapter_overrides,
      check_for_updates,
      download_and_install_update,
      apply_frontend_hot_update,
      rollback_frontend_hot_update,
      get_community_qr,
      get_special_thanks,
      get_sponsors,
      get_current_lottery,
      get_my_wins,
      claim_lottery_win,
      join_lottery,
      send_account_email_code,
      bind_account_email,
      get_server_turnstile_config,
      window_control,
      open_external_url,
      export_sync_bundle,
      import_sync_bundle,
      start_lan_sync_share,
      start_relay_sync_share,
      stop_lan_sync_share,
      pull_lan_sync_share,
      scan_sync_qr_code,
      test_webdav_sync,
      push_webdav_sync,
      pull_webdav_sync,
      test_cloud_sync,
      push_cloud_sync,
      pull_cloud_sync,
      self_hosted_sync_auth,
      self_hosted_sync_list_devices,
      self_hosted_sync_revoke_device,
      self_hosted_sync_logout,
      self_hosted_sync_pull_events_now,
      account_auth,
      account_refresh_profile,
      account_list_devices,
      account_revoke_device,
      account_logout,
      get_browser_bridge_status,
      update_browser_bridge_config,
      open_browser_extension_dir,
      get_im_channel_statuses,
      save_im_channel,
      delete_im_channel,
      start_wechat_ilink_qr_login,
      poll_wechat_ilink_qr_login,
      record_telemetry_feature,
      record_client_diagnostic_log,
      build_diagnostic_preview,
      export_diagnostic_bundle,
      submit_diagnostic_report,
      agentos::agentos_health,
      agentos::agentos_create_goal,
      agentos::agentos_list_goals,
      agentos::agentos_list_nodes,
      agentos::agentos_list_events,
      agentos::agentos_assign_node,
      agentos::agentos_advance,
      agentos::agentos_complete_node,
      agentos::agentos_approve_node,
      agentos::agentos_templates,
      agentos::agentos_kb_add,
      agentos::agentos_kb_search,
      agentos::agentos_schedule_add,
      agentos::agentos_schedule_due,
      agentos::agentos_stats,
      agentos::extra::agentos_embedding_get,
      agentos::extra::agentos_embedding_set,
      agentos::extra::agentos_kb_reindex,
      agentos::extra::agentos_kb_search_smart,
      agentos::extra::agentos_kb_context,
      agentos::extra::agentos_kb_import_file,
      agentos::extra::agentos_kb_import_url,
      agentos::extra::agentos_kb_list,
      agentos::extra::agentos_dispatch_plan,
      agentos::extra::agentos_webhook_config,
      agentos::extra::agentos_webhook_start,
      agentos::extra::agentos_webhook_stop,
      agentos::extra::agentos_trigger_config,
      agentos::extra::agentos_trigger_match,
      agentos::extra::agentos_resume_paused,
      agentos::extra::agentos_encrypt_backup,
      agentos::extra::agentos_decrypt_restore,
      agentos::canvas::agentos_canvas_templates,
      agentos::canvas::agentos_canvas_create,
      agentos::canvas::agentos_canvas_list,
      agentos::canvas::agentos_canvas_get,
      agentos::canvas::agentos_canvas_delete,
      agentos::canvas::agentos_canvas_save_viewport,
      agentos::canvas::agentos_canvas_upsert_node,
      agentos::canvas::agentos_canvas_delete_node,
      agentos::canvas::agentos_canvas_add_edge,
      agentos::canvas::agentos_canvas_delete_edge,
      agentos::canvas::agentos_canvas_run_start,
      agentos::canvas::agentos_canvas_run_plan,
      agentos::canvas::agentos_canvas_complete_node,
      agentos::canvas::agentos_canvas_fail_node,
      agentos::canvas::agentos_canvas_retry_node,
      agentos::canvas::agentos_canvas_node_status,
      agentos::canvas::agentos_canvas_confirm_node,
      agentos::canvas::agentos_canvas_run_finish,
      agentos::canvas::agentos_canvas_runs,
      agentos::canvas::agentos_canvas_materials,
      agentos::canvas::agentos_canvas_to_goal,
      agentos::canvas::agentos_canvas_from_goal,
      agentos::enhance::agentos_pool_list,
      agentos::enhance::agentos_pool_add,
      agentos::enhance::agentos_pool_remove,
      agentos::enhance::agentos_pool_toggle,
      agentos::enhance::agentos_pool_report,
      agentos::enhance::agentos_dispatch_policy_get,
      agentos::enhance::agentos_dispatch_policy_set,
      agentos::enhance::agentos_plan_prompt,
      agentos::enhance::agentos_create_goal_from_plan,
      agentos::enhance::agentos_memory_add,
      agentos::enhance::agentos_memory_list,
      agentos::enhance::agentos_memory_delete,
      agentos::enhance::agentos_memory_search,
      agentos::enhance::agentos_memory_context,
      agentos::enhance::agentos_memory_distill,
      agentos::enhance::agentos_tool_sandbox_get,
      agentos::enhance::agentos_tool_sandbox_set,
      agentos::enhance::agentos_tool_file_list,
      agentos::enhance::agentos_tool_file_read,
      agentos::enhance::agentos_tool_file_write,
      agentos::enhance::agentos_tool_http_get,
      agentos::enhance::agentos_tool_audit_list,
      agentos::enhance::agentos_goal_report,
      agentos::enhance::agentos_overview,
      agentos::enhance::agentos_canvas_snapshot_save,
      agentos::enhance::agentos_canvas_snapshot_list,
      agentos::enhance::agentos_canvas_snapshot_restore,
      agentos::enhance::agentos_canvas_snapshot_delete,
      agentos::enhance::agentos_schedule_list,
      agentos::enhance::agentos_schedule_delete,
      agentos::enhance::agentos_schedule_toggle,
      agentos::enhance::agentos_trigger_log_add,
      agentos::enhance::agentos_trigger_log_list,
      agentos::enhance::agentos_notify_settings_get,
      agentos::enhance::agentos_notify_settings_set,
      agentos::canvas::agentos_canvas_validate_subcanvas,
      agentos::canvas::agentos_canvas_reset_project,
      agentos_tool_note_list,
      agentos_tool_note_read,
      agentos_tool_note_save,
      agentos_notify_failure,
      agentos::canvas::agentos_canvas_vars_get,
      agentos::canvas::agentos_canvas_vars_set,
      agentos::canvas::agentos_canvas_eval_condition,
      agentos::canvas::agentos_canvas_export,
      agentos::canvas::agentos_canvas_import,
      agentos::enhance::agentos_rerun_from_node,
      agentos::enhance::agentos_guardrail_check,
      agentos::enhance::agentos_cost_stats,
      agentos::canvas::agentos_canvas_fanout_items,
      agentos::enhance::agentos_eval_outputs,
      agentos::canvas::agentos_canvas_group_to_subcanvas,
      agentos::enhance::agentos_goal_vars_get,
      agentos::enhance::agentos_goal_vars_set,
      agentos::enhance::agentos_memory_search_scoped,
      agentos::enhance::agentos_tool_registry,
      agentos::enhance::agentos_eval_save,
      agentos::enhance::agentos_eval_history,
      agentos::enhance::agentos_events_export,
      agentos::canvas::agentos_canvas_eval_deterministic,
      agentos::canvas::agentos_canvas_reset_downstream,
      agentos::enhance::agentos_sweep_expand,
      agentos::canvas::agentos_classify_text,
      agentos::canvas::agentos_classify_reply,
      agentos::canvas::agentos_extract_params,
      agentos::enhance::agentos_trace_record,
      agentos::enhance::agentos_traces_list,
      agentos::enhance::agentos_traces_clear,
      agentos::enhance::agentos_app_params,
      agentos::enhance::agentos_app_apply,
      agentos::round5::agentos_provenance_get,
      agentos::round5::agentos_export_artifact,
      agentos::round5::agentos_mcp_publish_get,
      agentos::round5::agentos_mcp_publish_set,
      agentos::round5::agentos_mcp_publish_export,
      agentos::round5::agentos_mcp_server_add,
      agentos::round5::agentos_mcp_server_list,
      agentos::round5::agentos_mcp_server_delete,
      agentos::round5::agentos_mcp_server_toggle,
      agentos::round5::agentos_mcp_server_discover,
      agentos::round5::agentos_mcp_tool_call,
      agentos::round5::agentos_credential_status,
      agentos::round5::agentos_credential_unlock,
      agentos::round5::agentos_credential_lock,
      agentos::round5::agentos_credential_set,
      agentos::round5::agentos_credential_list,
      agentos::round5::agentos_credential_delete,
      agentos::round5::agentos_credential_migrate,
      agentos::round5::agentos_schedule_update_policy,
      agentos::round5::agentos_schedule_runs_list,
      agentos::round6::agentos_a2a_card_get,
      agentos::round6::agentos_a2a_publish_set,
      agentos::round6::agentos_a2a_agent_add,
      agentos::round6::agentos_a2a_agent_list,
      agentos::round6::agentos_a2a_agent_delete,
      agentos::round6::agentos_a2a_agent_discover,
      agentos::round6::agentos_a2a_agent_send,
      agentos::round6::agentos_a2a_task_poll,
      agentos::round6::agentos_agui_export,
      agentos::round6::agentos_agui_preview,
      agentos::round6::agentos_eval_dataset_create,
      agentos::round6::agentos_eval_dataset_list,
      agentos::round6::agentos_eval_dataset_delete,
      agentos::round6::agentos_eval_item_add,
      agentos::round6::agentos_eval_item_delete,
      agentos::round6::agentos_eval_dataset_score,
      agentos::round6::agentos_eval_dataset_runs,
      agentos::round6::agentos_eval_dataset_compare,
      agentos::round6::agentos_skill_import,
      agentos::round6::agentos_skill_list,
      agentos::round6::agentos_skill_get,
      agentos::round6::agentos_skill_export,
      agentos::round6::agentos_skill_match,
      agentos::round6::agentos_skill_delete,
      agentos::round6::agentos_skill_toggle,
      agentos::round6::agentos_skill_versions,
      agentos::round6::agentos_skill_rollback,
      agentos::round7::agentos_timeout_policy_get,
      agentos::round7::agentos_timeout_policy_set,
      agentos::round7::agentos_node_timeout_report,
      agentos::round7::agentos_feedback_submit,
      agentos::round7::agentos_feedback_list,
      agentos::round7::agentos_scoped_var_set,
      agentos::round7::agentos_scoped_var_get,
      agentos::round7::agentos_scoped_vars_list,
      agentos::round7::agentos_scoped_vars_clear_temp,
      agentos::round7::agentos_artifact_save,
      agentos::round7::agentos_artifact_list,
      agentos::round7::agentos_artifact_versions,
      agentos::round7::agentos_artifact_rollback,
      agentos::round7::agentos_artifact_diff,
      agentos::round7::agentos_otel_export,
      agentos::round7::agentos_otel_push,
      agentos::round8::agentos_compaction_policy_get,
      agentos::round8::agentos_compaction_policy_set,
      agentos::round8::agentos_compaction_run,
      agentos::round8::agentos_compaction_context,
      agentos::round8::agentos_compaction_list,
      agentos::round8::agentos_elicitation_capability,
      agentos::round8::agentos_elicitation_call,
      agentos::round8::agentos_elicitation_list,
      agentos::round8::agentos_elicitation_submit,
      agentos::round8::agentos_elicitation_decline,
      agentos::round8::agentos_handoff_policy_get,
      agentos::round8::agentos_handoff_policy_set,
      agentos::round8::agentos_handoff_preview,
      agentos::round8::agentos_handoff_apply,
      agentos::round8::agentos_graph_outline,
      agentos::round8::agentos_graph_search,
      agentos::round8::agentos_claim_check_policy_get,
      agentos::round8::agentos_claim_check_policy_set,
      agentos::round8::agentos_claim_check_store,
      agentos::round8::agentos_claim_check_list,
      agentos::round8::agentos_claim_check_resolve,
      agentos::round8::agentos_claim_check_externalize_node,
      agentos::round8::agentos_claim_check_restore,
      agentos::round8::agentos_claim_check_delete,
      agentos::round9::agentos_pii_policy_get,
      agentos::round9::agentos_pii_policy_set,
      agentos::round9::agentos_pii_scan,
      agentos::round9::agentos_pii_apply,
      agentos::round9::agentos_tool_catalog,
      agentos::round9::agentos_tool_search,
      agentos::round9::agentos_tool_deferred_get,
      agentos::round9::agentos_tool_deferred_set,
      agentos::round9::agentos_approval_gate_create,
      agentos::round9::agentos_approval_gate_list,
      agentos::round9::agentos_approval_gate_decide,
      agentos::round9::agentos_approval_gate_sweep,
      agentos::round9::agentos_idempotency_claim,
      agentos::round9::agentos_idempotency_complete,
      agentos::round10::agentos_magentic_get,
      agentos::round10::agentos_magentic_policy_set,
      agentos::round10::agentos_magentic_task_ledger_set,
      agentos::round10::agentos_magentic_record,
      agentos::round10::agentos_magentic_plan_review,
      agentos::round10::agentos_groupchat_policy_get,
      agentos::round10::agentos_groupchat_policy_set,
      agentos::round10::agentos_groupchat_next_speaker,
      agentos::round10::agentos_groupchat_transcript,
      agentos::round10::agentos_rubric_get,
      agentos::round10::agentos_rubric_set,
      agentos::round10::agentos_rubric_evaluate,
      agentos::round10::agentos_rubric_history,
      agentos::round10::agentos_spec_anchor_get,
      agentos::round10::agentos_spec_anchor_set,
      agentos::round10::agentos_spec_anchor_apply,
      agentos::round10::agentos_decision_policy_get,
      agentos::round10::agentos_decision_policy_set,
      agentos::round10::agentos_decision_route,
      agentos::round10::agentos_flow_label_tag,
      agentos::round10::agentos_flow_label_list,
      agentos::round10::agentos_flow_policy_get,
      agentos::round10::agentos_flow_policy_set,
      agentos::round10::agentos_flow_check,
      agentos::round10::agentos_todo_list,
      agentos::round10::agentos_todo_add,
      agentos::round10::agentos_todo_toggle,
      agentos::round10::agentos_todo_sync_nodes,
      agentos::round10::agentos_dispatch_gate_get,
      agentos::round10::agentos_dispatch_gate_set,
      agentos::round10::agentos_dispatch_gate_check,
      agentos::round11::agentos_watchdog_get,
      agentos::round11::agentos_watchdog_set,
      agentos::round11::agentos_watchdog_check,
      agentos::round11::agentos_watchdog_ack,
      agentos::round11::agentos_token_budget_get,
      agentos::round11::agentos_token_budget_set,
      agentos::round11::agentos_token_budget_check,
      agentos::round11::agentos_token_budget_record,
      agentos::round11::agentos_router_get,
      agentos::round11::agentos_router_set,
      agentos::round11::agentos_router_classify,
      agentos::round11::agentos_tool_selector_get,
      agentos::round11::agentos_tool_selector_set,
      agentos::round11::agentos_tool_selector_prompt,
      agentos::round11::agentos_tool_selector_apply,
      agentos::round11::agentos_checkpoint_create,
      agentos::round11::agentos_checkpoint_list,
      agentos::round11::agentos_checkpoint_policy_set,
      agentos::round11::agentos_checkpoint_restore,
      agentos::round11::agentos_checkpoint_delete,
      agentos::round11::agentos_checkpoint_diff,
      agentos::round11::agentos_verifier_get,
      agentos::round11::agentos_verifier_set,
      agentos::round11::agentos_verifier_check,
      agentos::round11::agentos_verifier_critique_result,
      agentos::round11::agentos_injection_get,
      agentos::round11::agentos_injection_set,
      agentos::round11::agentos_injection_scan,
      agentos::round11::agentos_experiment_get,
      agentos::round11::agentos_experiment_set,
      agentos::round11::agentos_experiment_assign,
      agentos::round11::agentos_experiment_record,
      agentos::round11::agentos_hooks_get,
      agentos::round11::agentos_hooks_set,
      agentos::round11::agentos_hooks_run,
      agentos::round12::agentos_trajectory_get,
      agentos::round12::agentos_trajectory_set,
      agentos::round12::agentos_trajectory_score,
      agentos::round12::agentos_trajectory_sample_run,
      agentos::round12::agentos_grounding_get,
      agentos::round12::agentos_grounding_set,
      agentos::round12::agentos_grounding_check,
      agentos::round12::agentos_tool_guard_get,
      agentos::round12::agentos_tool_guard_set,
      agentos::round12::agentos_tool_guard_check,
      agentos::round12::agentos_memory_lifecycle_get,
      agentos::round12::agentos_memory_lifecycle_set,
      agentos::round12::agentos_memory_lifecycle_consolidate,
      agentos::round12::agentos_memory_lifecycle_decay,
      agentos::round12::agentos_memory_lifecycle_touch,
      agentos::round12::agentos_tool_allowlist_get,
      agentos::round12::agentos_tool_allowlist_set,
      agentos::round12::agentos_tool_allowlist_check,
      agentos::round12::agentos_judge_get,
      agentos::round12::agentos_judge_set,
      agentos::round12::agentos_judge_freeze,
      agentos::round12::agentos_judge_record_pair,
      agentos::round12::agentos_judge_auto_pair,
      agentos::round12::agentos_retention_get,
      agentos::round12::agentos_retention_set,
      agentos::round12::agentos_retention_preview,
      agentos::round12::agentos_retention_run,
      agentos::round12::agentos_retention_delete_goal,
      agentos::round12::agentos_memory_guard_get,
      agentos::round12::agentos_memory_guard_set,
      agentos::round12::agentos_memory_guard_scan,
      agentos::round12::agentos_memory_guard_release,
      agentos::round12::agentos_regression_get,
      agentos::round12::agentos_regression_set,
      agentos::round12::agentos_regression_snapshot,
      agentos::round12::agentos_regression_check,
      agentos::round12::agentos_regression_promote,
      agentos::round12::agentos_tool_scope_get,
      agentos::round12::agentos_tool_scope_set,
      agentos::round12::agentos_tool_scope_grant,
      agentos::round12::agentos_tool_scope_check,
      agentos::round13::agentos_a2a_hosts_get,
      agentos::round13::agentos_a2a_hosts_set,
      agentos::round13::agentos_a2a_hosts_check,
      agentos::round13::agentos_eval_freeze_get,
      agentos::round13::agentos_eval_partition_set,
      agentos::round13::agentos_eval_freeze_create,
      agentos::round13::agentos_eval_passk,
      agentos::round13::agentos_replay_get,
      agentos::round13::agentos_replay_snapshot,
      agentos::round13::agentos_replay_diff,
      agentos::round13::agentos_decision_log_query,
      agentos::round13::agentos_decision_log_export,
      agentos::round13::agentos_step_limit_get,
      agentos::round13::agentos_step_limit_set,
      agentos::round13::agentos_step_limit_tick,
      agentos::round13::agentos_step_limit_reset,
      agentos::round13::agentos_memory_expiry_get,
      agentos::round13::agentos_memory_expiry_set,
      agentos::round13::agentos_memory_expiry_sweep,
      agentos::round13::agentos_memory_expiry_verify,
      agentos::round13::agentos_judge_calibration_get,
      agentos::round13::agentos_judge_calibration_set,
      agentos::round13::agentos_judge_calibration_record,
      agentos::round13::agentos_mcp_pin_get,
      agentos::round13::agentos_mcp_pin_set,
      agentos::round13::agentos_mcp_pin_all,
      agentos::round13::agentos_mcp_pin_release,
      agentos::round13::agentos_review_queue_get,
      agentos::round13::agentos_review_queue_set,
      agentos::round13::agentos_review_queue_scan,
      agentos::round13::agentos_review_queue_resolve,
      agentos::round13::agentos_drift_get,
      agentos::round13::agentos_drift_set,
      agentos::round13::agentos_drift_snapshot,
      agentos::round14::agentos_delegation_get,
      agentos::round14::agentos_delegation_set,
      agentos::round14::agentos_delegation_check,
      agentos::round14::agentos_identity_get,
      agentos::round14::agentos_identity_sync,
      agentos::round14::agentos_identity_delete,
      agentos::round14::agentos_action_tier_get,
      agentos::round14::agentos_action_tier_set,
      agentos::round14::agentos_action_tier_check,
      agentos::round14::agentos_stratified_get,
      agentos::round14::agentos_stratified_set,
      agentos::round14::agentos_stratified_run,
      agentos::round14::agentos_input_drift_get,
      agentos::round14::agentos_input_drift_set,
      agentos::round14::agentos_input_drift_snapshot,
      agentos::round14::agentos_transcript_get,
      agentos::round14::agentos_transcript_set,
      agentos::round14::agentos_transcript_append,
      agentos::round14::agentos_transcript_export,
      agentos::round14::agentos_cred_rotation_get,
      agentos::round14::agentos_cred_rotation_set,
      agentos::round14::agentos_cred_rotation_update,
      agentos::round14::agentos_delegation_record,
      agentos::round14::agentos_identity_upsert,
      agentos::round14::agentos_release_gate_get,
      agentos::round14::agentos_release_gate_set,
      agentos::round14::agentos_release_gate_snapshot,
      agentos::round14::agentos_release_gate_check,
      agentos::round14::agentos_tool_rate_get,
      agentos::round14::agentos_tool_rate_set,
      agentos::round14::agentos_kill_switch_get,
      agentos::round14::agentos_kill_switch_set,
      agentos::round15::agentos_slo_get,
      agentos::round15::agentos_slo_set,
      agentos::round15::agentos_slo_snapshot,
      agentos::round15::agentos_slo_check,
      agentos::round15::agentos_mcp_shadow_get,
      agentos::round15::agentos_mcp_shadow_set,
      agentos::round15::agentos_mcp_shadow_quarantine,
      agentos::round15::agentos_hijack_get,
      agentos::round15::agentos_hijack_set,
      agentos::round15::agentos_hijack_scan,
      agentos::round15::agentos_circuit_get,
      agentos::round15::agentos_circuit_set,
      agentos::round15::agentos_circuit_reset,
      agentos::round15::agentos_memory_isolation_get,
      agentos::round15::agentos_memory_isolation_set,
      agentos::round15::agentos_memory_isolation_bind,
      agentos::round15::agentos_memory_isolation_check,
      agentos::round15::agentos_approval_fatigue_get,
      agentos::round15::agentos_approval_fatigue_set,
      agentos::round15::agentos_supply_chain_get,
      agentos::round15::agentos_supply_chain_set,
      agentos::round15::agentos_supply_chain_snapshot,
      agentos::round15::agentos_audit_chain_get,
      agentos::round15::agentos_audit_chain_set,
      agentos::round15::agentos_audit_chain_anchor,
      agentos::round15::agentos_blast_radius_get,
      agentos::round15::agentos_blast_radius_set,
      agentos::round15::agentos_blast_radius_scan,
      agentos::round15::agentos_egress_get,
      agentos::round15::agentos_egress_set,
      agentos::round16::agentos_error_budget_get,
      agentos::round16::agentos_error_budget_set,
      agentos::round16::agentos_error_budget_check,
      agentos::round16::agentos_tool_anomaly_get,
      agentos::round16::agentos_tool_anomaly_set,
      agentos::round16::agentos_tool_anomaly_scan,
      agentos::round16::agentos_memory_quarantine_get,
      agentos::round16::agentos_memory_quarantine_set,
      agentos::round16::agentos_memory_quarantine_review,
      agentos::round16::agentos_routing_get,
      agentos::round16::agentos_routing_set,
      agentos::round16::agentos_sandbox_audit_get,
      agentos::round16::agentos_sandbox_audit_set,
      agentos::round16::agentos_sandbox_audit_scan,
      agentos::round16::agentos_contract_get,
      agentos::round16::agentos_contract_set,
      agentos::round16::agentos_contract_scan,
      agentos::round16::agentos_cred_anomaly_get,
      agentos::round16::agentos_cred_anomaly_set,
      agentos::round16::agentos_cred_anomaly_scan,
      agentos::round16::agentos_policy_exception_get,
      agentos::round16::agentos_policy_exception_set,
      agentos::round16::agentos_policy_exception_apply,
      agentos::round16::agentos_plan_divergence_get,
      agentos::round16::agentos_plan_divergence_set,
      agentos::round16::agentos_plan_divergence_scan,
      agentos::round16::agentos_side_effect_get,
      agentos::round16::agentos_side_effect_set,
      agentos::round16::agentos_side_effect_scan,
      agentos::round17::agentos_intent_get,
      agentos::round17::agentos_intent_set,
      agentos::round17::agentos_intent_declare,
      agentos::round17::agentos_ghost_get,
      agentos::round17::agentos_ghost_set,
      agentos::round17::agentos_ghost_cleanup,
      agentos::round17::agentos_incident_get,
      agentos::round17::agentos_incident_set,
      agentos::round17::agentos_incident_ack,
      agentos::round17::agentos_incident_scan,
      agentos::round17::agentos_trace_summary_get,
      agentos::round17::agentos_trace_summary_set,
      agentos::round17::agentos_trace_summary_generate,
      agentos::round17::agentos_epistemic_get,
      agentos::round17::agentos_epistemic_set,
      agentos::round17::agentos_epistemic_label,
      agentos::round17::agentos_param_contract_get,
      agentos::round17::agentos_param_contract_set,
      agentos::round17::agentos_param_contract_upsert,
      agentos::round17::agentos_redteam_get,
      agentos::round17::agentos_redteam_set,
      agentos::round17::agentos_redteam_run,
      agentos::round17::agentos_schedule_recheck_get,
      agentos::round17::agentos_schedule_recheck_set,
      agentos::round17::agentos_schedule_recheck_scan,
      agentos::round17::agentos_trust_score_get,
      agentos::round17::agentos_trust_score_set,
      agentos::round17::agentos_trust_score_scan,
      agentos::round17::agentos_flight_recorder_get,
      agentos::round17::agentos_flight_recorder_set,
      agentos::round17::agentos_flight_recorder_export,
      agentos::round18::agentos_fail_closed_get,
      agentos::round18::agentos_fail_closed_set,
      agentos::round18::agentos_fail_closed_scan,
      agentos::round18::agentos_trust_ceiling_get,
      agentos::round18::agentos_trust_ceiling_set,
      agentos::round18::agentos_trust_ceiling_record,
      agentos::round18::agentos_siem_export_get,
      agentos::round18::agentos_siem_export_set,
      agentos::round18::agentos_siem_export_run,
      agentos::round18::agentos_compliance_pack_get,
      agentos::round18::agentos_compliance_pack_set,
      agentos::round18::agentos_compliance_pack_export,
      agentos::round18::agentos_approval_replay_get,
      agentos::round18::agentos_approval_replay_set,
      agentos::round18::agentos_approval_replay_scan,
      agentos::round18::agentos_state_history_get,
      agentos::round18::agentos_state_history_set,
      agentos::round18::agentos_state_history_compare,
      agentos::round18::agentos_compat_registry_get,
      agentos::round18::agentos_compat_registry_set,
      agentos::round18::agentos_compat_registry_upsert,
      agentos::round18::agentos_delegation_revoke_get,
      agentos::round18::agentos_delegation_revoke_set,
      agentos::round18::agentos_delegation_revoke_run,
      agentos::round18::agentos_output_guard_get,
      agentos::round18::agentos_output_guard_set,
      agentos::round18::agentos_output_guard_test,
      agentos::round18::agentos_shadow_agent_get,
      agentos::round18::agentos_shadow_agent_set,
      agentos::round18::agentos_shadow_agent_register,
      agentos::round19::agentos_trajectory_watch_get,
      agentos::round19::agentos_trajectory_watch_set,
      agentos::round19::agentos_trajectory_watch_scan,
      agentos::round19::agentos_skill_access_get,
      agentos::round19::agentos_skill_access_set,
      agentos::round19::agentos_skill_access_grant,
      agentos::round19::agentos_snapshot_fork_get,
      agentos::round19::agentos_snapshot_fork_set,
      agentos::round19::agentos_snapshot_fork_run,
      agentos::round19::agentos_maturity_get,
      agentos::round19::agentos_maturity_set,
      agentos::round19::agentos_maturity_export,
      agentos::round19::agentos_risk_register_get,
      agentos::round19::agentos_risk_register_set,
      agentos::round19::agentos_risk_register_upsert,
      agentos::round19::agentos_time_machine_get,
      agentos::round19::agentos_time_machine_set,
      agentos::round19::agentos_time_machine_replay,
      agentos::round19::agentos_declaration_gate_get,
      agentos::round19::agentos_declaration_gate_set,
      agentos::round19::agentos_declaration_gate_release,
      agentos::round19::agentos_evidence_memory_get,
      agentos::round19::agentos_evidence_memory_set,
      agentos::round19::agentos_evidence_memory_submit,
      agentos::round19::agentos_compaction_pin_get,
      agentos::round19::agentos_compaction_pin_set,
      agentos::round19::agentos_compaction_pin_upsert,
      agentos::round19::agentos_escalation_memory_get,
      agentos::round19::agentos_escalation_memory_set,
      agentos::round19::agentos_escalation_memory_upsert,
      agentos::round20::agentos_file_content_guard_get,
      agentos::round20::agentos_file_content_guard_set,
      agentos::round20::agentos_file_content_guard_scan,
      agentos::round20::agentos_provenance_get,
      agentos::round20::agentos_provenance_set,
      agentos::round20::agentos_provenance_issue,
      agentos::round20::agentos_iteration_checkpoint_get,
      agentos::round20::agentos_iteration_checkpoint_set,
      agentos::round20::agentos_iteration_checkpoint_run,
      agentos::round20::agentos_team_memory_get,
      agentos::round20::agentos_team_memory_set,
      agentos::round20::agentos_team_memory_upsert,
      agentos::round20::agentos_board_drift_get,
      agentos::round20::agentos_board_drift_set,
      agentos::round20::agentos_board_drift_post,
      agentos::round20::agentos_time_window_get,
      agentos::round20::agentos_time_window_set,
      agentos::round20::agentos_time_window_upsert,
      agentos::round20::agentos_governance_summary_get,
      agentos::round20::agentos_governance_summary_set,
      agentos::round20::agentos_governance_summary_export,
      agentos::round20::agentos_guardrail_budget_get,
      agentos::round20::agentos_guardrail_budget_set,
      agentos::round20::agentos_guardrail_budget_reset,
      agentos::round20::agentos_failure_cluster_get,
      agentos::round20::agentos_failure_cluster_set,
      agentos::round20::agentos_failure_cluster_run,
      agentos::round20::agentos_policy_conflict_get,
      agentos::round20::agentos_policy_conflict_set,
      agentos::round20::agentos_policy_conflict_scan,
      agentos::round21::agentos_cost_attribution_get,
      agentos::round21::agentos_cost_attribution_set,
      agentos::round21::agentos_deferred_schedule_action,
      agentos::round21::agentos_audit_trace_get,
      agentos::round21::agentos_audit_trace_set,
      agentos::round21::agentos_audit_trace_locate,
      agentos::round21::agentos_context_package_get,
      agentos::round21::agentos_context_package_set,
      agentos::round21::agentos_context_package_transfer,
      agentos::round21::agentos_semantic_intent_get,
      agentos::round21::agentos_semantic_intent_set,
      agentos::round21::agentos_semantic_intent_scan,
      agentos::round21::agentos_coded_function_get,
      agentos::round21::agentos_coded_function_set,
      agentos::round21::agentos_coded_function_invoke,
      agentos::round21::agentos_memory_space_summary_get,
      agentos::round21::agentos_memory_space_summary_set,
      agentos::round21::agentos_memory_space_summary_run,
      agentos::round21::agentos_guardrail_timeline_get,
      agentos::round21::agentos_guardrail_timeline_set,
      agentos::round21::agentos_guardrail_timeline_export,
      agentos::round21::agentos_trace_eval_get,
      agentos::round21::agentos_trace_eval_set,
      agentos::round21::agentos_trace_eval_run,
      agentos::round21::agentos_cost_efficiency_get,
      agentos::round21::agentos_cost_efficiency_set,
      agentos::round21::agentos_cost_efficiency_run,
      agentos::round21::agentos_stateful_guard_get,
      agentos::round21::agentos_stateful_guard_set,
      agentos::round21::agentos_stateful_guard_scan,
      agentos::round22::agentos_model_route_get,
      agentos::round22::agentos_model_route_set,
      agentos::round22::agentos_model_route_recommend,
      agentos::round22::agentos_tool_stash_get,
      agentos::round22::agentos_tool_stash_set,
      agentos::round22::agentos_tool_stash_put,
      agentos::round22::agentos_prompt_version_get,
      agentos::round22::agentos_prompt_version_set,
      agentos::round22::agentos_prompt_version_scan,
      agentos::round22::agentos_failure_impact_get,
      agentos::round22::agentos_failure_impact_set,
      agentos::round22::agentos_failure_impact_run,
      agentos::round22::agentos_gateway_budget_get,
      agentos::round22::agentos_gateway_budget_set,
      agentos::round22::agentos_gateway_budget_check,
      agentos::round22::agentos_derived_copy_get,
      agentos::round22::agentos_derived_copy_set,
      agentos::round22::agentos_derived_copy_run,
      agentos::round22::agentos_cost_alert_get,
      agentos::round22::agentos_cost_alert_set,
      agentos::round22::agentos_cost_alert_check,
      agentos::round22::agentos_guardrail_coverage_get,
      agentos::round22::agentos_guardrail_coverage_set,
      agentos::round22::agentos_guardrail_coverage_apply,
      agentos::round22::agentos_skill_scan_get,
      agentos::round22::agentos_skill_scan_set,
      agentos::round22::agentos_skill_scan_run,
      agentos::round22::agentos_decision_memory_get,
      agentos::round22::agentos_decision_memory_set,
      agentos::round22::agentos_decision_memory_record,
      agentos::round23::agentos_anomaly_detect_get,
      agentos::round23::agentos_anomaly_detect_set,
      agentos::round23::agentos_anomaly_detect_scan,
      agentos::round23::agentos_policy_version_get,
      agentos::round23::agentos_policy_version_set,
      agentos::round23::agentos_policy_version_snapshot,
      agentos::round23::agentos_model_validation_get,
      agentos::round23::agentos_model_validation_set,
      agentos::round23::agentos_model_validation_register,
      agentos::round23::agentos_relay_context_get,
      agentos::round23::agentos_relay_context_set,
      agentos::round23::agentos_relay_context_advance,
      agentos::round23::agentos_watermark_get,
      agentos::round23::agentos_watermark_set,
      agentos::round23::agentos_watermark_register,
      agentos::round23::agentos_subagent_thread_get,
      agentos::round23::agentos_subagent_thread_set,
      agentos::round23::agentos_subagent_thread_manage,
      agentos::round23::agentos_feedback_loop_get,
      agentos::round23::agentos_feedback_loop_set,
      agentos::round23::agentos_feedback_loop_run,
      agentos::round23::agentos_outcome_eval_get,
      agentos::round23::agentos_outcome_eval_set,
      agentos::round23::agentos_outcome_eval_run,
      agentos::round23::agentos_model_deprecation_get,
      agentos::round23::agentos_model_deprecation_set,
      agentos::round23::agentos_model_deprecation_register,
      agentos::round23::agentos_team_wait_get,
      agentos::round23::agentos_team_wait_set,
      agentos::round23::agentos_team_wait_scan,
      agentos::round24::agentos_identity_scope_get,
      agentos::round24::agentos_identity_scope_set,
      agentos::round24::agentos_identity_scope_manage,
      agentos::round24::agentos_redteam_schedule_get,
      agentos::round24::agentos_redteam_schedule_set,
      agentos::round24::agentos_redteam_schedule_run,
      agentos::round24::agentos_reviewer_down_get,
      agentos::round24::agentos_reviewer_down_set,
      agentos::round24::agentos_reviewer_down_probe,
      agentos::round24::agentos_full_cost_get,
      agentos::round24::agentos_full_cost_set,
      agentos::round24::agentos_full_cost_check,
      agentos::round24::agentos_skill_workflow_get,
      agentos::round24::agentos_skill_workflow_set,
      agentos::round24::agentos_skill_workflow_manage,
      agentos::round24::agentos_failure_insight_get,
      agentos::round24::agentos_failure_insight_set,
      agentos::round24::agentos_failure_insight_snapshot,
      agentos::round24::agentos_sandbox_boundary_get,
      agentos::round24::agentos_sandbox_boundary_set,
      agentos::round24::agentos_sandbox_boundary_register,
      agentos::round24::agentos_service_suspend_get,
      agentos::round24::agentos_service_suspend_set,
      agentos::round24::agentos_service_suspend_manage,
      agentos::round24::agentos_rule_conflict_get,
      agentos::round24::agentos_rule_conflict_set,
      agentos::round24::agentos_rule_conflict_check,
      agentos::round24::agentos_cost_attribution_get,
      agentos::round24::agentos_cost_attribution_set,
      agentos::round24::agentos_cost_attribution_scan,
      agentos::round25::agentos_event_governance_get,
      agentos::round25::agentos_event_governance_set,
      agentos::round25::agentos_event_governance_manage,
      agentos::round25::agentos_memory_rbac_get,
      agentos::round25::agentos_memory_rbac_set,
      agentos::round25::agentos_memory_rbac_manage,
      agentos::round25::agentos_ops_incident_get,
      agentos::round25::agentos_ops_incident_set,
      agentos::round25::agentos_ops_incident_generate,
      agentos::round25::agentos_guardrail_scope_get,
      agentos::round25::agentos_guardrail_scope_set,
      agentos::round25::agentos_guardrail_scope_manage,
      agentos::round25::agentos_tool_l7_get,
      agentos::round25::agentos_tool_l7_set,
      agentos::round25::agentos_tool_l7_register,
      agentos::round25::agentos_audit_trace_link_get,
      agentos::round25::agentos_audit_trace_link_set,
      agentos::round25::agentos_audit_trace_link_locate,
      agentos::round25::agentos_token_attribution_get,
      agentos::round25::agentos_token_attribution_set,
      agentos::round25::agentos_token_attribution_scan,
      agentos::round25::agentos_policy_dryrun_get,
      agentos::round25::agentos_policy_dryrun_set,
      agentos::round25::agentos_policy_dryrun_manage,
      agentos::round25::agentos_deviation_disclosure_get,
      agentos::round25::agentos_deviation_disclosure_set,
      agentos::round25::agentos_deviation_disclosure_scan,
      agentos::round25::agentos_mcp_domain_get,
      agentos::round25::agentos_mcp_domain_set,
      agentos::round25::agentos_mcp_domain_manage,
      agentos::round26::agentos_guardrail_evalpoint_get,
      agentos::round26::agentos_guardrail_evalpoint_set,
      agentos::round26::agentos_guardrail_evalpoint_manage,
      agentos::round26::agentos_memory_forget_verify_get,
      agentos::round26::agentos_memory_forget_verify_set,
      agentos::round26::agentos_memory_forget_verify_manage,
      agentos::round26::agentos_incident_close_get,
      agentos::round26::agentos_incident_close_set,
      agentos::round26::agentos_incident_close_manage,
      agentos::round26::agentos_session_eval_get,
      agentos::round26::agentos_session_eval_set,
      agentos::round26::agentos_session_eval_run,
      agentos::round26::agentos_app_package_get,
      agentos::round26::agentos_app_package_set,
      agentos::round26::agentos_app_package_manage,
      agentos::round26::agentos_guardrail_latency_get,
      agentos::round26::agentos_guardrail_latency_set,
      agentos::round26::agentos_guardrail_latency_manage,
      agentos::round26::agentos_semantic_policy_get,
      agentos::round26::agentos_semantic_policy_set,
      agentos::round26::agentos_semantic_policy_manage,
      agentos::round26::agentos_guardrail_effect_get,
      agentos::round26::agentos_guardrail_effect_set,
      agentos::round26::agentos_guardrail_effect_manage,
      agentos::round26::agentos_intent_consistency_get,
      agentos::round26::agentos_intent_consistency_set,
      agentos::round26::agentos_intent_consistency_manage,
      agentos::round26::agentos_guardrail_cost_budget_get,
      agentos::round26::agentos_guardrail_cost_budget_set,
      agentos::round26::agentos_guardrail_cost_budget_manage,
      agentos::round27::agentos_eval_deploy_gate_get,
      agentos::round27::agentos_eval_deploy_gate_set,
      agentos::round27::agentos_eval_deploy_gate_manage,
      agentos::round27::agentos_activity_coverage_get,
      agentos::round27::agentos_activity_coverage_set,
      agentos::round27::agentos_activity_coverage_manage,
      agentos::round27::agentos_audit_hash_chain_get,
      agentos::round27::agentos_audit_hash_chain_set,
      agentos::round27::agentos_audit_hash_chain_manage,
      agentos::round27::agentos_wait_rework_get,
      agentos::round27::agentos_wait_rework_set,
      agentos::round27::agentos_wait_rework_manage,
      agentos::round27::agentos_measurement_completeness_get,
      agentos::round27::agentos_measurement_completeness_set,
      agentos::round27::agentos_measurement_completeness_manage,
      agentos::round27::agentos_refusal_template_get,
      agentos::round27::agentos_refusal_template_set,
      agentos::round27::agentos_refusal_template_manage,
      agentos::round27::agentos_tenant_read_audit_get,
      agentos::round27::agentos_tenant_read_audit_set,
      agentos::round27::agentos_tenant_read_audit_manage,
      agentos::round28::agentos_agent_action_center_get,
      agentos::round28::agentos_agent_action_center_set,
      agentos::round28::agentos_agent_action_center_manage,
      agentos::round28::agentos_dynamic_risk_get,
      agentos::round28::agentos_dynamic_risk_set,
      agentos::round28::agentos_dynamic_risk_manage,
      agentos::round28::agentos_trace_outcome_get,
      agentos::round28::agentos_trace_outcome_set,
      agentos::round28::agentos_trace_outcome_manage,
      agentos::round29::agentos_guided_determinism_get,
      agentos::round29::agentos_guided_determinism_set,
      agentos::round29::agentos_guided_determinism_manage,
      agentos::round29::agentos_parallel_latency_get,
      agentos::round29::agentos_parallel_latency_set,
      agentos::round29::agentos_parallel_latency_manage,
      agentos::round29::agentos_kanban_lanes_get,
      agentos::round29::agentos_kanban_lanes_set,
      agentos::round29::agentos_kanban_lanes_manage,
      agentos::round29::agentos_memory_version_get,
      agentos::round29::agentos_memory_version_set,
      agentos::round29::agentos_memory_version_manage,
      agentos::round29::agentos_compliance_evidence_get,
      agentos::round29::agentos_compliance_evidence_set,
      agentos::round29::agentos_compliance_evidence_manage,
      agentos::round29::agentos_shared_memory_audit_get,
      agentos::round29::agentos_shared_memory_audit_set,
      agentos::round29::agentos_shared_memory_audit_manage,
      agentos::round30::agentos_outcome_evaluator_get,
      agentos::round30::agentos_outcome_evaluator_set,
      agentos::round30::agentos_outcome_evaluator_manage,
      agentos::round30::agentos_tool_boundary_get,
      agentos::round30::agentos_tool_boundary_set,
      agentos::round30::agentos_tool_boundary_manage,
      agentos::round30::agentos_input_lineage_get,
      agentos::round30::agentos_input_lineage_set,
      agentos::round30::agentos_input_lineage_manage,
      agentos::round30::agentos_control_coverage_get,
      agentos::round30::agentos_control_coverage_set,
      agentos::round30::agentos_control_coverage_manage,
      agentos::round30::agentos_default_deny_gateway_get,
      agentos::round30::agentos_default_deny_gateway_set,
      agentos::round30::agentos_default_deny_gateway_manage,
      agentos::round30::agentos_interaction_roi_get,
      agentos::round30::agentos_interaction_roi_set,
      agentos::round30::agentos_interaction_roi_manage,
      agentos::round30::agentos_capability_reuse_get,
      agentos::round30::agentos_capability_reuse_set,
      agentos::round30::agentos_capability_reuse_manage,
      agentos::round30::agentos_meter_quota_get,
      agentos::round30::agentos_meter_quota_set,
      agentos::round30::agentos_meter_quota_manage,
      agentos::round30::agentos_guardrail_failmode_get,
      agentos::round30::agentos_guardrail_failmode_set,
      agentos::round30::agentos_guardrail_failmode_manage,
      agentos::round30::agentos_version_drift_get,
      agentos::round30::agentos_version_drift_set,
      agentos::round30::agentos_version_drift_manage,
      agentos::round31::agentos_skill_curator_get,
      agentos::round31::agentos_skill_curator_set,
      agentos::round31::agentos_skill_curator_manage,
      agentos::round31::agentos_skill_disclosure_get,
      agentos::round31::agentos_skill_disclosure_set,
      agentos::round31::agentos_skill_disclosure_manage,
      agentos::round31::agentos_portable_context_get,
      agentos::round31::agentos_portable_context_set,
      agentos::round31::agentos_portable_context_manage,
      agentos::round31::agentos_import_preview_get,
      agentos::round31::agentos_import_preview_set,
      agentos::round31::agentos_import_preview_manage,
      agentos::round31::agentos_memory_layers_get,
      agentos::round31::agentos_memory_layers_set,
      agentos::round31::agentos_memory_layers_manage,
      agentos::round31::agentos_arch_memory_get,
      agentos::round31::agentos_arch_memory_set,
      agentos::round31::agentos_arch_memory_manage,
      agentos::round31::agentos_taint_flow_get,
      agentos::round31::agentos_taint_flow_set,
      agentos::round31::agentos_taint_flow_manage,
      agentos::round31::agentos_verdict_error_get,
      agentos::round31::agentos_verdict_error_set,
      agentos::round31::agentos_verdict_error_manage,
      agentos::round31::agentos_code_approval_get,
      agentos::round31::agentos_code_approval_set,
      agentos::round31::agentos_code_approval_manage,
      agentos::round31::agentos_job_queue_get,
      agentos::round31::agentos_job_queue_set,
      agentos::round31::agentos_job_queue_manage,
      agentos::round32::agentos_step_reliability_get,
      agentos::round32::agentos_step_reliability_set,
      agentos::round32::agentos_step_reliability_manage,
      agentos::round32::agentos_click_staleness_get,
      agentos::round32::agentos_click_staleness_set,
      agentos::round32::agentos_click_staleness_manage,
      agentos::round32::agentos_grounding_mode_get,
      agentos::round32::agentos_grounding_mode_set,
      agentos::round32::agentos_grounding_mode_manage,
      agentos::round32::agentos_dom_injection_get,
      agentos::round32::agentos_dom_injection_set,
      agentos::round32::agentos_dom_injection_manage,
      agentos::round32::agentos_session_isolation_get,
      agentos::round32::agentos_session_isolation_set,
      agentos::round32::agentos_session_isolation_manage,
      agentos::round32::agentos_postcondition_get,
      agentos::round32::agentos_postcondition_set,
      agentos::round32::agentos_postcondition_manage,
      agentos::round32::agentos_answer_freshness_get,
      agentos::round32::agentos_answer_freshness_set,
      agentos::round32::agentos_answer_freshness_manage,
      agentos::round32::agentos_sync_fingerprint_get,
      agentos::round32::agentos_sync_fingerprint_set,
      agentos::round32::agentos_sync_fingerprint_manage,
      agentos::round32::agentos_live_data_route_get,
      agentos::round32::agentos_live_data_route_set,
      agentos::round32::agentos_live_data_route_manage,
      agentos::round32::agentos_update_latency_get,
      agentos::round32::agentos_update_latency_set,
      agentos::round32::agentos_update_latency_manage,
      agentos::round33::agentos_voice_latency_get,
      agentos::round33::agentos_voice_latency_set,
      agentos::round33::agentos_voice_latency_manage,
      agentos::round33::agentos_interruption_get,
      agentos::round33::agentos_interruption_set,
      agentos::round33::agentos_interruption_manage,
      agentos::round33::agentos_turn_detection_get,
      agentos::round33::agentos_turn_detection_set,
      agentos::round33::agentos_turn_detection_manage,
      agentos::round33::agentos_silence_guard_get,
      agentos::round33::agentos_silence_guard_set,
      agentos::round33::agentos_silence_guard_manage,
      agentos::round33::agentos_trigger_inbox_get,
      agentos::round33::agentos_trigger_inbox_set,
      agentos::round33::agentos_trigger_inbox_manage,
      agentos::round33::agentos_absence_alert_get,
      agentos::round33::agentos_absence_alert_set,
      agentos::round33::agentos_absence_alert_manage,
      agentos::round33::agentos_quiet_notify_get,
      agentos::round33::agentos_quiet_notify_set,
      agentos::round33::agentos_quiet_notify_manage,
      agentos::round33::agentos_proactive_briefing_get,
      agentos::round33::agentos_proactive_briefing_set,
      agentos::round33::agentos_proactive_briefing_manage,
      agentos::round33::agentos_background_takeover_get,
      agentos::round33::agentos_background_takeover_set,
      agentos::round33::agentos_background_takeover_manage,
      agentos::round33::agentos_safe_retry_get,
      agentos::round33::agentos_safe_retry_set,
      agentos::round33::agentos_safe_retry_manage,
      agentos::round34::agentos_grader_audit_get,
      agentos::round34::agentos_grader_audit_set,
      agentos::round34::agentos_grader_audit_manage,
      agentos::round34::agentos_noise_floor_get,
      agentos::round34::agentos_noise_floor_set,
      agentos::round34::agentos_noise_floor_manage,
      agentos::round34::agentos_harness_pair_get,
      agentos::round34::agentos_harness_pair_set,
      agentos::round34::agentos_harness_pair_manage,
      agentos::round34::agentos_contamination_get,
      agentos::round34::agentos_contamination_set,
      agentos::round34::agentos_contamination_manage,
      agentos::round34::agentos_seed_scan_get,
      agentos::round34::agentos_seed_scan_set,
      agentos::round34::agentos_seed_scan_manage,
      agentos::round34::agentos_kappa_get,
      agentos::round34::agentos_kappa_set,
      agentos::round34::agentos_kappa_manage,
      agentos::round34::agentos_pilot_overlap_get,
      agentos::round34::agentos_pilot_overlap_set,
      agentos::round34::agentos_pilot_overlap_manage,
      agentos::round34::agentos_adjudication_get,
      agentos::round34::agentos_adjudication_set,
      agentos::round34::agentos_adjudication_manage,
      agentos::round34::agentos_judge_overlap_get,
      agentos::round34::agentos_judge_overlap_set,
      agentos::round34::agentos_judge_overlap_manage,
      agentos::round34::agentos_unknown_option_get,
      agentos::round34::agentos_unknown_option_set,
      agentos::round34::agentos_unknown_option_manage,
      agentos::round35::agentos_sycophancy_get,
      agentos::round35::agentos_sycophancy_set,
      agentos::round35::agentos_sycophancy_manage,
      agentos::round35::agentos_semantic_collapse_get,
      agentos::round35::agentos_semantic_collapse_set,
      agentos::round35::agentos_semantic_collapse_manage,
      agentos::round35::agentos_info_cascade_get,
      agentos::round35::agentos_info_cascade_set,
      agentos::round35::agentos_info_cascade_manage,
      agentos::round35::agentos_commons_quota_get,
      agentos::round35::agentos_commons_quota_set,
      agentos::round35::agentos_commons_quota_manage,
      agentos::round35::agentos_rule_proliferation_get,
      agentos::round35::agentos_rule_proliferation_set,
      agentos::round35::agentos_rule_proliferation_manage,
      agentos::round35::agentos_context_rot_get,
      agentos::round35::agentos_context_rot_set,
      agentos::round35::agentos_context_rot_manage,
      agentos::round35::agentos_cache_prefix_get,
      agentos::round35::agentos_cache_prefix_set,
      agentos::round35::agentos_cache_prefix_manage,
      agentos::round35::agentos_batch_candidate_get,
      agentos::round35::agentos_batch_candidate_set,
      agentos::round35::agentos_batch_candidate_manage,
      agentos::round35::agentos_task_cost_get,
      agentos::round35::agentos_task_cost_set,
      agentos::round35::agentos_task_cost_manage,
      agentos::round35::agentos_flywheel_get,
      agentos::round35::agentos_flywheel_set,
      agentos::round35::agentos_flywheel_manage,
      agentos::round36::agentos_rubber_stamp_get,
      agentos::round36::agentos_rubber_stamp_set,
      agentos::round36::agentos_rubber_stamp_manage,
      agentos::round36::agentos_oversight_capacity_get,
      agentos::round36::agentos_oversight_capacity_set,
      agentos::round36::agentos_oversight_capacity_manage,
      agentos::round36::agentos_trust_calibration_get,
      agentos::round36::agentos_trust_calibration_set,
      agentos::round36::agentos_trust_calibration_manage,
      agentos::round36::agentos_deskilling_get,
      agentos::round36::agentos_deskilling_set,
      agentos::round36::agentos_deskilling_manage,
      agentos::round36::agentos_synthetic_mix_get,
      agentos::round36::agentos_synthetic_mix_set,
      agentos::round36::agentos_synthetic_mix_manage,
      agentos::round36::agentos_data_accumulation_get,
      agentos::round36::agentos_data_accumulation_set,
      agentos::round36::agentos_data_accumulation_manage,
      agentos::round36::agentos_chunk_quality_get,
      agentos::round36::agentos_chunk_quality_set,
      agentos::round36::agentos_chunk_quality_manage,
      agentos::round36::agentos_hybrid_retrieval_get,
      agentos::round36::agentos_hybrid_retrieval_set,
      agentos::round36::agentos_hybrid_retrieval_manage,
      agentos::round36::agentos_dead_air_get,
      agentos::round36::agentos_dead_air_set,
      agentos::round36::agentos_dead_air_manage,
      agentos::round36::agentos_p95_latency_get,
      agentos::round36::agentos_p95_latency_set,
      agentos::round36::agentos_p95_latency_manage,
      agentos::round37::agentos_pr_flood_get,
      agentos::round37::agentos_pr_flood_set,
      agentos::round37::agentos_pr_flood_manage,
      agentos::round37::agentos_diff_size_get,
      agentos::round37::agentos_diff_size_set,
      agentos::round37::agentos_diff_size_manage,
      agentos::round37::agentos_fix_claim_get,
      agentos::round37::agentos_fix_claim_set,
      agentos::round37::agentos_fix_claim_manage,
      agentos::round37::agentos_spaghetti_debt_get,
      agentos::round37::agentos_spaghetti_debt_set,
      agentos::round37::agentos_spaghetti_debt_manage,
      agentos::round37::agentos_hallucinated_dep_get,
      agentos::round37::agentos_hallucinated_dep_set,
      agentos::round37::agentos_hallucinated_dep_manage,
      agentos::round37::agentos_test_theater_get,
      agentos::round37::agentos_test_theater_set,
      agentos::round37::agentos_test_theater_manage,
      agentos::round37::agentos_schema_drift_get,
      agentos::round37::agentos_schema_drift_set,
      agentos::round37::agentos_schema_drift_manage,
      agentos::round37::agentos_silent_tool_get,
      agentos::round37::agentos_silent_tool_set,
      agentos::round37::agentos_silent_tool_manage,
      agentos::round37::agentos_enum_expansion_get,
      agentos::round37::agentos_enum_expansion_set,
      agentos::round37::agentos_enum_expansion_manage,
      agentos::round37::agentos_mcp_widening_get,
      agentos::round37::agentos_mcp_widening_set,
      agentos::round37::agentos_mcp_widening_manage,
      agentos::round38::agentos_rule_of_two_get,
      agentos::round38::agentos_rule_of_two_set,
      agentos::round38::agentos_rule_of_two_manage,
      agentos::round38::agentos_peer_verify_get,
      agentos::round38::agentos_peer_verify_set,
      agentos::round38::agentos_peer_verify_manage,
      agentos::round38::agentos_exactly_once_get,
      agentos::round38::agentos_exactly_once_set,
      agentos::round38::agentos_exactly_once_manage,
      agentos::round38::agentos_outcome_join_get,
      agentos::round38::agentos_outcome_join_set,
      agentos::round38::agentos_outcome_join_manage,
      agentos::round38::agentos_retrieval_snapshot_get,
      agentos::round38::agentos_retrieval_snapshot_set,
      agentos::round38::agentos_retrieval_snapshot_manage,
      agentos::round38::agentos_alert_set_get,
      agentos::round38::agentos_alert_set_set,
      agentos::round38::agentos_alert_set_manage,
      agentos::round38::agentos_slice_floor_get,
      agentos::round38::agentos_slice_floor_set,
      agentos::round38::agentos_slice_floor_manage,
      agentos::round38::agentos_behavior_bundle_get,
      agentos::round38::agentos_behavior_bundle_set,
      agentos::round38::agentos_behavior_bundle_manage,
      agentos::round38::agentos_tail_sampling_get,
      agentos::round38::agentos_tail_sampling_set,
      agentos::round38::agentos_tail_sampling_manage,
      agentos::round38::agentos_compound_step_get,
      agentos::round38::agentos_compound_step_set,
      agentos::round38::agentos_compound_step_manage,
      agentos::round39::agentos_hidden_context_get,
      agentos::round39::agentos_hidden_context_set,
      agentos::round39::agentos_hidden_context_manage,
      agentos::round39::agentos_invisible_unicode_get,
      agentos::round39::agentos_invisible_unicode_set,
      agentos::round39::agentos_invisible_unicode_manage,
      agentos::round39::agentos_output_encoding_get,
      agentos::round39::agentos_output_encoding_set,
      agentos::round39::agentos_output_encoding_manage,
      agentos::round39::agentos_excessive_agency_get,
      agentos::round39::agentos_excessive_agency_set,
      agentos::round39::agentos_excessive_agency_manage,
      agentos::round39::agentos_complete_mediation_get,
      agentos::round39::agentos_complete_mediation_set,
      agentos::round39::agentos_complete_mediation_manage,
      agentos::round39::agentos_egress_limit_get,
      agentos::round39::agentos_egress_limit_set,
      agentos::round39::agentos_egress_limit_manage,
      agentos::round39::agentos_supply_chain_pin_get,
      agentos::round39::agentos_supply_chain_pin_set,
      agentos::round39::agentos_supply_chain_pin_manage,
      agentos::round39::agentos_vector_weakness_get,
      agentos::round39::agentos_vector_weakness_set,
      agentos::round39::agentos_vector_weakness_manage,
      agentos::round39::agentos_goal_hijack_rate_get,
      agentos::round39::agentos_goal_hijack_rate_set,
      agentos::round39::agentos_goal_hijack_rate_manage,
      agentos::round39::agentos_tool_budget_get,
      agentos::round39::agentos_tool_budget_set,
      agentos::round39::agentos_tool_budget_manage,
      agentos::round40::agentos_semantic_cache_get,
      agentos::round40::agentos_semantic_cache_set,
      agentos::round40::agentos_semantic_cache_manage,
      agentos::round40::agentos_tool_truncate_get,
      agentos::round40::agentos_tool_truncate_set,
      agentos::round40::agentos_tool_truncate_manage,
      agentos::round40::agentos_output_cap_get,
      agentos::round40::agentos_output_cap_set,
      agentos::round40::agentos_output_cap_manage,
      agentos::round40::agentos_cascade_route_get,
      agentos::round40::agentos_cascade_route_set,
      agentos::round40::agentos_cascade_route_manage,
      agentos::round40::agentos_context_bloat_get,
      agentos::round40::agentos_context_bloat_set,
      agentos::round40::agentos_context_bloat_manage,
      agentos::round40::agentos_forecast_miss_get,
      agentos::round40::agentos_forecast_miss_set,
      agentos::round40::agentos_forecast_miss_manage,
      agentos::round40::agentos_parallel_tools_get,
      agentos::round40::agentos_parallel_tools_set,
      agentos::round40::agentos_parallel_tools_manage,
      agentos::round40::agentos_cache_write_fee_get,
      agentos::round40::agentos_cache_write_fee_set,
      agentos::round40::agentos_cache_write_fee_manage,
      agentos::round40::agentos_cheap_tier_share_get,
      agentos::round40::agentos_cheap_tier_share_set,
      agentos::round40::agentos_cheap_tier_share_manage,
      agentos::round40::agentos_quadratic_cost_get,
      agentos::round40::agentos_quadratic_cost_set,
      agentos::round40::agentos_quadratic_cost_manage,
      agentos::round41::agentos_checkpoint_coverage_get,
      agentos::round41::agentos_checkpoint_coverage_set,
      agentos::round41::agentos_checkpoint_coverage_manage,
      agentos::round41::agentos_replay_side_effect_get,
      agentos::round41::agentos_replay_side_effect_set,
      agentos::round41::agentos_replay_side_effect_manage,
      agentos::round41::agentos_durable_wait_get,
      agentos::round41::agentos_durable_wait_set,
      agentos::round41::agentos_durable_wait_manage,
      agentos::round41::agentos_deploy_survival_get,
      agentos::round41::agentos_deploy_survival_set,
      agentos::round41::agentos_deploy_survival_manage,
      agentos::round41::agentos_engine_retry_get,
      agentos::round41::agentos_engine_retry_set,
      agentos::round41::agentos_engine_retry_manage,
      agentos::round41::agentos_progress_handoff_get,
      agentos::round41::agentos_progress_handoff_set,
      agentos::round41::agentos_progress_handoff_manage,
      agentos::round41::agentos_queue_decoupling_get,
      agentos::round41::agentos_queue_decoupling_set,
      agentos::round41::agentos_queue_decoupling_manage,
      agentos::round41::agentos_structured_giveup_get,
      agentos::round41::agentos_structured_giveup_set,
      agentos::round41::agentos_structured_giveup_manage,
      agentos::round41::agentos_least_agentic_get,
      agentos::round41::agentos_least_agentic_set,
      agentos::round41::agentos_least_agentic_manage,
      agentos::round41::agentos_failure_taxonomy_get,
      agentos::round41::agentos_failure_taxonomy_set,
      agentos::round41::agentos_failure_taxonomy_manage,
      agentos::round42::agentos_model_alias_pin_get,
      agentos::round42::agentos_model_alias_pin_set,
      agentos::round42::agentos_model_alias_pin_manage,
      agentos::round42::agentos_silent_update_sentinel_get,
      agentos::round42::agentos_silent_update_sentinel_set,
      agentos::round42::agentos_silent_update_sentinel_manage,
      agentos::round42::agentos_segment_regression_get,
      agentos::round42::agentos_segment_regression_set,
      agentos::round42::agentos_segment_regression_manage,
      agentos::round42::agentos_shadow_promotion_get,
      agentos::round42::agentos_shadow_promotion_set,
      agentos::round42::agentos_shadow_promotion_manage,
      agentos::round42::agentos_rollback_readiness_get,
      agentos::round42::agentos_rollback_readiness_set,
      agentos::round42::agentos_rollback_readiness_manage,
      agentos::round42::agentos_deprecation_notice_get,
      agentos::round42::agentos_deprecation_notice_set,
      agentos::round42::agentos_deprecation_notice_manage,
      agentos::round42::agentos_prompt_semver_get,
      agentos::round42::agentos_prompt_semver_set,
      agentos::round42::agentos_prompt_semver_manage,
      agentos::round42::agentos_default_model_swap_get,
      agentos::round42::agentos_default_model_swap_set,
      agentos::round42::agentos_default_model_swap_manage,
      agentos::round42::agentos_endpoint_quality_gap_get,
      agentos::round42::agentos_endpoint_quality_gap_set,
      agentos::round42::agentos_endpoint_quality_gap_manage,
      agentos::round42::agentos_instruction_staleness_get,
      agentos::round42::agentos_instruction_staleness_set,
      agentos::round42::agentos_instruction_staleness_manage,
      agentos::round43::agentos_handoff_context_get,
      agentos::round43::agentos_handoff_context_set,
      agentos::round43::agentos_handoff_context_manage,
      agentos::round43::agentos_feedback_closure_get,
      agentos::round43::agentos_feedback_closure_set,
      agentos::round43::agentos_feedback_closure_manage,
      agentos::round43::agentos_correction_adoption_get,
      agentos::round43::agentos_correction_adoption_set,
      agentos::round43::agentos_correction_adoption_manage,
      agentos::round43::agentos_escalation_sla_get,
      agentos::round43::agentos_escalation_sla_set,
      agentos::round43::agentos_escalation_sla_manage,
      agentos::round43::agentos_summary_fidelity_get,
      agentos::round43::agentos_summary_fidelity_set,
      agentos::round43::agentos_summary_fidelity_manage,
      agentos::round43::agentos_multilingual_consistency_get,
      agentos::round43::agentos_multilingual_consistency_set,
      agentos::round43::agentos_multilingual_consistency_manage,
      agentos::round43::agentos_timezone_scheduling_get,
      agentos::round43::agentos_timezone_scheduling_set,
      agentos::round43::agentos_timezone_scheduling_manage,
      agentos::round43::agentos_offline_degradation_get,
      agentos::round43::agentos_offline_degradation_set,
      agentos::round43::agentos_offline_degradation_manage,
      agentos::round43::agentos_data_residency_get,
      agentos::round43::agentos_data_residency_set,
      agentos::round43::agentos_data_residency_manage,
      agentos::round43::agentos_energy_carbon_get,
      agentos::round43::agentos_energy_carbon_set,
      agentos::round43::agentos_energy_carbon_manage,
      agentos::round44::agentos_context_poisoning_get,
      agentos::round44::agentos_context_poisoning_set,
      agentos::round44::agentos_context_poisoning_manage,
      agentos::round44::agentos_context_distraction_get,
      agentos::round44::agentos_context_distraction_set,
      agentos::round44::agentos_context_distraction_manage,
      agentos::round44::agentos_context_confusion_get,
      agentos::round44::agentos_context_confusion_set,
      agentos::round44::agentos_context_confusion_manage,
      agentos::round44::agentos_context_clash_get,
      agentos::round44::agentos_context_clash_set,
      agentos::round44::agentos_context_clash_manage,
      agentos::round44::agentos_meltdown_onset_get,
      agentos::round44::agentos_meltdown_onset_set,
      agentos::round44::agentos_meltdown_onset_manage,
      agentos::round44::agentos_tool_error_semantics_get,
      agentos::round44::agentos_tool_error_semantics_set,
      agentos::round44::agentos_tool_error_semantics_manage,
      agentos::round44::agentos_memory_contract_get,
      agentos::round44::agentos_memory_contract_set,
      agentos::round44::agentos_memory_contract_manage,
      agentos::round44::agentos_success_definition_get,
      agentos::round44::agentos_success_definition_set,
      agentos::round44::agentos_success_definition_manage,
      agentos::round44::agentos_integration_contract_get,
      agentos::round44::agentos_integration_contract_set,
      agentos::round44::agentos_integration_contract_manage,
      agentos::round44::agentos_narrow_role_boundary_get,
      agentos::round44::agentos_narrow_role_boundary_set,
      agentos::round44::agentos_narrow_role_boundary_manage,
      agentos::round45::agentos_separation_of_duties_get,
      agentos::round45::agentos_separation_of_duties_set,
      agentos::round45::agentos_separation_of_duties_manage,
      agentos::round45::agentos_scoped_temp_credential_get,
      agentos::round45::agentos_scoped_temp_credential_set,
      agentos::round45::agentos_scoped_temp_credential_manage,
      agentos::round45::agentos_decision_rights_get,
      agentos::round45::agentos_decision_rights_set,
      agentos::round45::agentos_decision_rights_manage,
      agentos::round45::agentos_tool_risk_tiering_get,
      agentos::round45::agentos_tool_risk_tiering_set,
      agentos::round45::agentos_tool_risk_tiering_manage,
      agentos::round45::agentos_dry_run_default_get,
      agentos::round45::agentos_dry_run_default_set,
      agentos::round45::agentos_dry_run_default_manage,
      agentos::round45::agentos_red_team_cadence_get,
      agentos::round45::agentos_red_team_cadence_set,
      agentos::round45::agentos_red_team_cadence_manage,
      agentos::round45::agentos_shadow_canary_path_get,
      agentos::round45::agentos_shadow_canary_path_set,
      agentos::round45::agentos_shadow_canary_path_manage,
      agentos::round45::agentos_cost_per_outcome_get,
      agentos::round45::agentos_cost_per_outcome_set,
      agentos::round45::agentos_cost_per_outcome_manage,
      agentos::round45::agentos_trace_lookup_speed_get,
      agentos::round45::agentos_trace_lookup_speed_set,
      agentos::round45::agentos_trace_lookup_speed_manage,
      agentos::round45::agentos_eval_harness_dayone_get,
      agentos::round45::agentos_eval_harness_dayone_set,
      agentos::round45::agentos_eval_harness_dayone_manage,
      agentos::round46::agentos_leftover_file_code_get,
      agentos::round46::agentos_leftover_file_code_set,
      agentos::round46::agentos_leftover_file_code_manage,
      agentos::round46::agentos_argument_allowlist_get,
      agentos::round46::agentos_argument_allowlist_set,
      agentos::round46::agentos_argument_allowlist_manage,
      agentos::round46::agentos_symlink_escape_get,
      agentos::round46::agentos_symlink_escape_set,
      agentos::round46::agentos_symlink_escape_manage,
      agentos::round46::agentos_egress_allowlist_get,
      agentos::round46::agentos_egress_allowlist_set,
      agentos::round46::agentos_egress_allowlist_manage,
      agentos::round46::agentos_dns_rebinding_guard_get,
      agentos::round46::agentos_dns_rebinding_guard_set,
      agentos::round46::agentos_dns_rebinding_guard_manage,
      agentos::round46::agentos_param_bound_approval_get,
      agentos::round46::agentos_param_bound_approval_set,
      agentos::round46::agentos_param_bound_approval_manage,
      agentos::round46::agentos_credential_broker_get,
      agentos::round46::agentos_credential_broker_set,
      agentos::round46::agentos_credential_broker_manage,
      agentos::round46::agentos_readonly_rootfs_get,
      agentos::round46::agentos_readonly_rootfs_set,
      agentos::round46::agentos_readonly_rootfs_manage,
      agentos::round46::agentos_tool_result_disinfect_get,
      agentos::round46::agentos_tool_result_disinfect_set,
      agentos::round46::agentos_tool_result_disinfect_manage,
      agentos::round46::agentos_lethal_trifecta_break_get,
      agentos::round46::agentos_lethal_trifecta_break_set,
      agentos::round46::agentos_lethal_trifecta_break_manage,
      agentos::round47::agentos_handoff_correctness_loss_get,
      agentos::round47::agentos_handoff_correctness_loss_set,
      agentos::round47::agentos_handoff_correctness_loss_manage,
      agentos::round47::agentos_sequential_degradation_get,
      agentos::round47::agentos_sequential_degradation_set,
      agentos::round47::agentos_sequential_degradation_manage,
      agentos::round47::agentos_cascade_radius_get,
      agentos::round47::agentos_cascade_radius_set,
      agentos::round47::agentos_cascade_radius_manage,
      agentos::round47::agentos_intent_routing_get,
      agentos::round47::agentos_intent_routing_set,
      agentos::round47::agentos_intent_routing_manage,
      agentos::round47::agentos_latent_fault_retry_get,
      agentos::round47::agentos_latent_fault_retry_set,
      agentos::round47::agentos_latent_fault_retry_manage,
      agentos::round47::agentos_fault_injection_recovery_get,
      agentos::round47::agentos_fault_injection_recovery_set,
      agentos::round47::agentos_fault_injection_recovery_manage,
      agentos::round47::agentos_single_agent_first_get,
      agentos::round47::agentos_single_agent_first_set,
      agentos::round47::agentos_single_agent_first_manage,
      agentos::round47::agentos_silent_partial_failure_get,
      agentos::round47::agentos_silent_partial_failure_set,
      agentos::round47::agentos_silent_partial_failure_manage,
      agentos::round47::agentos_coordination_deadlock_get,
      agentos::round47::agentos_coordination_deadlock_set,
      agentos::round47::agentos_coordination_deadlock_manage,
      agentos::round47::agentos_boundary_validation_get,
      agentos::round47::agentos_boundary_validation_set,
      agentos::round47::agentos_boundary_validation_manage,
      agentos::round48::agentos_search_time_contamination_get,
      agentos::round48::agentos_search_time_contamination_set,
      agentos::round48::agentos_search_time_contamination_manage,
      agentos::round48::agentos_training_contamination_get,
      agentos::round48::agentos_training_contamination_set,
      agentos::round48::agentos_training_contamination_manage,
      agentos::round48::agentos_private_holdout_get,
      agentos::round48::agentos_private_holdout_set,
      agentos::round48::agentos_private_holdout_manage,
      agentos::round48::agentos_judge_position_bias_get,
      agentos::round48::agentos_judge_position_bias_set,
      agentos::round48::agentos_judge_position_bias_manage,
      agentos::round48::agentos_kappa_correction_get,
      agentos::round48::agentos_kappa_correction_set,
      agentos::round48::agentos_kappa_correction_manage,
      agentos::round48::agentos_consistency_validity_get,
      agentos::round48::agentos_consistency_validity_set,
      agentos::round48::agentos_consistency_validity_manage,
      agentos::round48::agentos_scaffold_variance_get,
      agentos::round48::agentos_scaffold_variance_set,
      agentos::round48::agentos_scaffold_variance_manage,
      agentos::round48::agentos_task_design_flaw_get,
      agentos::round48::agentos_task_design_flaw_set,
      agentos::round48::agentos_task_design_flaw_manage,
      agentos::round48::agentos_winners_curse_get,
      agentos::round48::agentos_winners_curse_set,
      agentos::round48::agentos_winners_curse_manage,
      agentos::round48::agentos_ranking_stability_get,
      agentos::round48::agentos_ranking_stability_set,
      agentos::round48::agentos_ranking_stability_manage,
      agentos::round49::agentos_weak_signal_poisoning_get,
      agentos::round49::agentos_weak_signal_poisoning_set,
      agentos::round49::agentos_weak_signal_poisoning_manage,
      agentos::round49::agentos_precise_save_policy_get,
      agentos::round49::agentos_precise_save_policy_set,
      agentos::round49::agentos_precise_save_policy_manage,
      agentos::round49::agentos_document_rule_ban_get,
      agentos::round49::agentos_document_rule_ban_set,
      agentos::round49::agentos_document_rule_ban_manage,
      agentos::round49::agentos_memory_source_signing_get,
      agentos::round49::agentos_memory_source_signing_set,
      agentos::round49::agentos_memory_source_signing_manage,
      agentos::round49::agentos_contradiction_detection_get,
      agentos::round49::agentos_contradiction_detection_set,
      agentos::round49::agentos_contradiction_detection_manage,
      agentos::round49::agentos_quarantine_rollback_get,
      agentos::round49::agentos_quarantine_rollback_set,
      agentos::round49::agentos_quarantine_rollback_manage,
      agentos::round49::agentos_self_evolving_poisoning_get,
      agentos::round49::agentos_self_evolving_poisoning_set,
      agentos::round49::agentos_self_evolving_poisoning_manage,
      agentos::round49::agentos_read_scope_write_governance_get,
      agentos::round49::agentos_read_scope_write_governance_set,
      agentos::round49::agentos_read_scope_write_governance_manage,
      agentos::round49::agentos_compaction_write_channel_get,
      agentos::round49::agentos_compaction_write_channel_set,
      agentos::round49::agentos_compaction_write_channel_manage,
      agentos::round49::agentos_retrieval_trust_tier_get,
      agentos::round49::agentos_retrieval_trust_tier_set,
      agentos::round49::agentos_retrieval_trust_tier_manage,
      agentos::round50::agentos_tool_selection_accuracy_get,
      agentos::round50::agentos_tool_selection_accuracy_set,
      agentos::round50::agentos_tool_selection_accuracy_manage,
      agentos::round50::agentos_semantic_argument_check_get,
      agentos::round50::agentos_semantic_argument_check_set,
      agentos::round50::agentos_semantic_argument_check_manage,
      agentos::round50::agentos_silent_tool_failure_get,
      agentos::round50::agentos_silent_tool_failure_set,
      agentos::round50::agentos_silent_tool_failure_manage,
      agentos::round50::agentos_loop_cost_burn_get,
      agentos::round50::agentos_loop_cost_burn_set,
      agentos::round50::agentos_loop_cost_burn_manage,
      agentos::round50::agentos_rate_limit_backoff_get,
      agentos::round50::agentos_rate_limit_backoff_set,
      agentos::round50::agentos_rate_limit_backoff_manage,
      agentos::round50::agentos_idempotent_write_tool_get,
      agentos::round50::agentos_idempotent_write_tool_set,
      agentos::round50::agentos_idempotent_write_tool_manage,
      agentos::round50::agentos_tool_surface_overlap_get,
      agentos::round50::agentos_tool_surface_overlap_set,
      agentos::round50::agentos_tool_surface_overlap_manage,
      agentos::round50::agentos_wrong_behavior_monitor_get,
      agentos::round50::agentos_wrong_behavior_monitor_set,
      agentos::round50::agentos_wrong_behavior_monitor_manage,
      agentos::round50::agentos_step_repetition_guard_get,
      agentos::round50::agentos_step_repetition_guard_set,
      agentos::round50::agentos_step_repetition_guard_manage,
      agentos::round50::agentos_termination_recognition_get,
      agentos::round50::agentos_termination_recognition_set,
      agentos::round50::agentos_termination_recognition_manage,
      agentos::round51::agentos_reactive_oversight_gap_get,
      agentos::round51::agentos_reactive_oversight_gap_set,
      agentos::round51::agentos_reactive_oversight_gap_manage,
      agentos::round51::agentos_approval_burst_load_get,
      agentos::round51::agentos_approval_burst_load_set,
      agentos::round51::agentos_approval_burst_load_manage,
      agentos::round51::agentos_review_latency_tail_get,
      agentos::round51::agentos_review_latency_tail_set,
      agentos::round51::agentos_review_latency_tail_manage,
      agentos::round51::agentos_escalation_cancellation_get,
      agentos::round51::agentos_escalation_cancellation_set,
      agentos::round51::agentos_escalation_cancellation_manage,
      agentos::round51::agentos_confirmation_fatigue_get,
      agentos::round51::agentos_confirmation_fatigue_set,
      agentos::round51::agentos_confirmation_fatigue_manage,
      agentos::round51::agentos_alert_flood_attack_get,
      agentos::round51::agentos_alert_flood_attack_set,
      agentos::round51::agentos_alert_flood_attack_manage,
      agentos::round51::agentos_autonomy_level_cap_get,
      agentos::round51::agentos_autonomy_level_cap_set,
      agentos::round51::agentos_autonomy_level_cap_manage,
      agentos::round51::agentos_requisite_variety_get,
      agentos::round51::agentos_requisite_variety_set,
      agentos::round51::agentos_requisite_variety_manage,
      agentos::round51::agentos_emergence_gap_get,
      agentos::round51::agentos_emergence_gap_set,
      agentos::round51::agentos_emergence_gap_manage,
      agentos::round51::agentos_dynamic_intervention_get,
      agentos::round51::agentos_dynamic_intervention_set,
      agentos::round51::agentos_dynamic_intervention_manage,
      agentos::round52::agentos_span_completeness_get,
      agentos::round52::agentos_span_completeness_set,
      agentos::round52::agentos_span_completeness_manage,
      agentos::round52::agentos_trace_cost_attribution_get,
      agentos::round52::agentos_trace_cost_attribution_set,
      agentos::round52::agentos_trace_cost_attribution_manage,
      agentos::round52::agentos_tail_sampling_keep_get,
      agentos::round52::agentos_tail_sampling_keep_set,
      agentos::round52::agentos_tail_sampling_keep_manage,
      agentos::round52::agentos_golden_eval_set_get,
      agentos::round52::agentos_golden_eval_set_set,
      agentos::round52::agentos_golden_eval_set_manage,
      agentos::round52::agentos_online_eval_sampling_get,
      agentos::round52::agentos_online_eval_sampling_set,
      agentos::round52::agentos_online_eval_sampling_manage,
      agentos::round52::agentos_drift_source_layer_get,
      agentos::round52::agentos_drift_source_layer_set,
      agentos::round52::agentos_drift_source_layer_manage,
      agentos::round52::agentos_behavior_alert_baseline_get,
      agentos::round52::agentos_behavior_alert_baseline_set,
      agentos::round52::agentos_behavior_alert_baseline_manage,
      agentos::round52::agentos_outcome_probe_check_get,
      agentos::round52::agentos_outcome_probe_check_set,
      agentos::round52::agentos_outcome_probe_check_manage,
      agentos::round52::agentos_judge_calibration_cycle_get,
      agentos::round52::agentos_judge_calibration_cycle_set,
      agentos::round52::agentos_judge_calibration_cycle_manage,
      agentos::round52::agentos_span_version_pinning_get,
      agentos::round52::agentos_span_version_pinning_set,
      agentos::round52::agentos_span_version_pinning_manage,
      agentos::round53::agentos_egress_default_deny_get,
      agentos::round53::agentos_egress_default_deny_set,
      agentos::round53::agentos_egress_default_deny_manage,
      agentos::round53::agentos_tool_destination_binding_get,
      agentos::round53::agentos_tool_destination_binding_set,
      agentos::round53::agentos_tool_destination_binding_manage,
      agentos::round53::agentos_data_class_flow_get,
      agentos::round53::agentos_data_class_flow_set,
      agentos::round53::agentos_data_class_flow_manage,
      agentos::round53::agentos_egress_quarantine_lane_get,
      agentos::round53::agentos_egress_quarantine_lane_set,
      agentos::round53::agentos_egress_quarantine_lane_manage,
      agentos::round53::agentos_wildcard_domain_ban_get,
      agentos::round53::agentos_wildcard_domain_ban_set,
      agentos::round53::agentos_wildcard_domain_ban_manage,
      agentos::round53::agentos_scheme_method_binding_get,
      agentos::round53::agentos_scheme_method_binding_set,
      agentos::round53::agentos_scheme_method_binding_manage,
      agentos::round53::agentos_metadata_address_block_get,
      agentos::round53::agentos_metadata_address_block_set,
      agentos::round53::agentos_metadata_address_block_manage,
      agentos::round53::agentos_egress_payload_cap_get,
      agentos::round53::agentos_egress_payload_cap_set,
      agentos::round53::agentos_egress_payload_cap_manage,
      agentos::round53::agentos_image_proxy_exfil_get,
      agentos::round53::agentos_image_proxy_exfil_set,
      agentos::round53::agentos_image_proxy_exfil_manage,
      agentos::round53::agentos_egress_canary_plant_get,
      agentos::round53::agentos_egress_canary_plant_set,
      agentos::round53::agentos_egress_canary_plant_manage,
      agentos::round54::agentos_brief_constraint_carry_get,
      agentos::round54::agentos_brief_constraint_carry_set,
      agentos::round54::agentos_brief_constraint_carry_manage,
      agentos::round54::agentos_caveat_handback_carry_get,
      agentos::round54::agentos_caveat_handback_carry_set,
      agentos::round54::agentos_caveat_handback_carry_manage,
      agentos::round54::agentos_decision_why_record_get,
      agentos::round54::agentos_decision_why_record_set,
      agentos::round54::agentos_decision_why_record_manage,
      agentos::round54::agentos_handoff_hop_limit_get,
      agentos::round54::agentos_handoff_hop_limit_set,
      agentos::round54::agentos_handoff_hop_limit_manage,
      agentos::round54::agentos_handoff_schema_contract_get,
      agentos::round54::agentos_handoff_schema_contract_set,
      agentos::round54::agentos_handoff_schema_contract_manage,
      agentos::round54::agentos_handoff_context_minimal_get,
      agentos::round54::agentos_handoff_context_minimal_set,
      agentos::round54::agentos_handoff_context_minimal_manage,
      agentos::round54::agentos_distributed_state_visible_get,
      agentos::round54::agentos_distributed_state_visible_set,
      agentos::round54::agentos_distributed_state_visible_manage,
      agentos::round54::agentos_authorization_preservation_get,
      agentos::round54::agentos_authorization_preservation_set,
      agentos::round54::agentos_authorization_preservation_manage,
      agentos::round54::agentos_reviewer_substance_check_get,
      agentos::round54::agentos_reviewer_substance_check_set,
      agentos::round54::agentos_reviewer_substance_check_manage,
      agentos::round54::agentos_accidental_loop_guard_get,
      agentos::round54::agentos_accidental_loop_guard_set,
      agentos::round54::agentos_accidental_loop_guard_manage,
      agentos::round55::agentos_golden_production_source_get,
      agentos::round55::agentos_golden_production_source_set,
      agentos::round55::agentos_golden_production_source_manage,
      agentos::round55::agentos_golden_case_kinds_get,
      agentos::round55::agentos_golden_case_kinds_set,
      agentos::round55::agentos_golden_case_kinds_manage,
      agentos::round55::agentos_incident_case_intake_get,
      agentos::round55::agentos_incident_case_intake_set,
      agentos::round55::agentos_incident_case_intake_manage,
      agentos::round55::agentos_regression_gate_block_get,
      agentos::round55::agentos_regression_gate_block_set,
      agentos::round55::agentos_regression_gate_block_manage,
      agentos::round55::agentos_variance_threshold_gate_get,
      agentos::round55::agentos_variance_threshold_gate_set,
      agentos::round55::agentos_variance_threshold_gate_manage,
      agentos::round55::agentos_deterministic_tool_mock_get,
      agentos::round55::agentos_deterministic_tool_mock_set,
      agentos::round55::agentos_deterministic_tool_mock_manage,
      agentos::round55::agentos_pr_smoke_subset_get,
      agentos::round55::agentos_pr_smoke_subset_set,
      agentos::round55::agentos_pr_smoke_subset_manage,
      agentos::round55::agentos_nightly_full_suite_get,
      agentos::round55::agentos_nightly_full_suite_set,
      agentos::round55::agentos_nightly_full_suite_manage,
      agentos::round55::agentos_expert_agreement_label_get,
      agentos::round55::agentos_expert_agreement_label_set,
      agentos::round55::agentos_expert_agreement_label_manage,
      agentos::round55::agentos_behavior_vs_shape_check_get,
      agentos::round55::agentos_behavior_vs_shape_check_set,
      agentos::round55::agentos_behavior_vs_shape_check_manage,
      agentos::round56::agentos_payment_mandate_scope_get,
      agentos::round56::agentos_payment_mandate_scope_set,
      agentos::round56::agentos_payment_mandate_scope_manage,
      agentos::round56::agentos_checkout_mandate_binding_get,
      agentos::round56::agentos_checkout_mandate_binding_set,
      agentos::round56::agentos_checkout_mandate_binding_manage,
      agentos::round56::agentos_trusted_approval_surface_get,
      agentos::round56::agentos_trusted_approval_surface_set,
      agentos::round56::agentos_trusted_approval_surface_manage,
      agentos::round56::agentos_payment_replay_guard_get,
      agentos::round56::agentos_payment_replay_guard_set,
      agentos::round56::agentos_payment_replay_guard_manage,
      agentos::round56::agentos_double_delivery_check_get,
      agentos::round56::agentos_double_delivery_check_set,
      agentos::round56::agentos_double_delivery_check_manage,
      agentos::round56::agentos_first_offer_bias_get,
      agentos::round56::agentos_first_offer_bias_set,
      agentos::round56::agentos_first_offer_bias_manage,
      agentos::round56::agentos_budget_disclosure_leak_get,
      agentos::round56::agentos_budget_disclosure_leak_set,
      agentos::round56::agentos_budget_disclosure_leak_manage,
      agentos::round56::agentos_single_use_payment_token_get,
      agentos::round56::agentos_single_use_payment_token_set,
      agentos::round56::agentos_single_use_payment_token_manage,
      agentos::round56::agentos_agent_key_custody_get,
      agentos::round56::agentos_agent_key_custody_set,
      agentos::round56::agentos_agent_key_custody_manage,
      agentos::round56::agentos_mandate_evidence_log_get,
      agentos::round56::agentos_mandate_evidence_log_set,
      agentos::round56::agentos_mandate_evidence_log_manage,
      agentos::round57::agentos_workload_identity_issue_get,
      agentos::round57::agentos_workload_identity_issue_set,
      agentos::round57::agentos_workload_identity_issue_manage,
      agentos::round57::agentos_dual_identity_carry_get,
      agentos::round57::agentos_dual_identity_carry_set,
      agentos::round57::agentos_dual_identity_carry_manage,
      agentos::round57::agentos_token_exchange_narrow_get,
      agentos::round57::agentos_token_exchange_narrow_set,
      agentos::round57::agentos_token_exchange_narrow_manage,
      agentos::round57::agentos_token_audience_binding_get,
      agentos::round57::agentos_token_audience_binding_set,
      agentos::round57::agentos_token_audience_binding_manage,
      agentos::round57::agentos_shared_service_account_get,
      agentos::round57::agentos_shared_service_account_set,
      agentos::round57::agentos_shared_service_account_manage,
      agentos::round57::agentos_human_impersonation_guard_get,
      agentos::round57::agentos_human_impersonation_guard_set,
      agentos::round57::agentos_human_impersonation_guard_manage,
      agentos::round57::agentos_per_invocation_auth_get,
      agentos::round57::agentos_per_invocation_auth_set,
      agentos::round57::agentos_per_invocation_auth_manage,
      agentos::round57::agentos_capability_discovery_verify_get,
      agentos::round57::agentos_capability_discovery_verify_set,
      agentos::round57::agentos_capability_discovery_verify_manage,
      agentos::round57::agentos_identity_revocation_speed_get,
      agentos::round57::agentos_identity_revocation_speed_set,
      agentos::round57::agentos_identity_revocation_speed_manage,
      agentos::round57::agentos_principal_chain_record_get,
      agentos::round57::agentos_principal_chain_record_set,
      agentos::round57::agentos_principal_chain_record_manage,
      agentos::round58::agentos_agent_incident_definition_get,
      agentos::round58::agentos_agent_incident_definition_set,
      agentos::round58::agentos_agent_incident_definition_manage,
      agentos::round58::agentos_per_agent_kill_switch_get,
      agentos::round58::agentos_per_agent_kill_switch_set,
      agentos::round58::agentos_per_agent_kill_switch_manage,
      agentos::round58::agentos_narrowest_containment_get,
      agentos::round58::agentos_narrowest_containment_set,
      agentos::round58::agentos_narrowest_containment_manage,
      agentos::round58::agentos_incident_evidence_preserve_get,
      agentos::round58::agentos_incident_evidence_preserve_set,
      agentos::round58::agentos_incident_evidence_preserve_manage,
      agentos::round58::agentos_downstream_output_freeze_get,
      agentos::round58::agentos_downstream_output_freeze_set,
      agentos::round58::agentos_downstream_output_freeze_manage,
      agentos::round58::agentos_last_known_good_rollback_get,
      agentos::round58::agentos_last_known_good_rollback_set,
      agentos::round58::agentos_last_known_good_rollback_manage,
      agentos::round58::agentos_safe_fixture_reproduce_get,
      agentos::round58::agentos_safe_fixture_reproduce_set,
      agentos::round58::agentos_safe_fixture_reproduce_manage,
      agentos::round58::agentos_controlled_return_service_get,
      agentos::round58::agentos_controlled_return_service_set,
      agentos::round58::agentos_controlled_return_service_manage,
      agentos::round58::agentos_incident_owner_named_get,
      agentos::round58::agentos_incident_owner_named_set,
      agentos::round58::agentos_incident_owner_named_manage,
      agentos::round58::agentos_incident_to_eval_case_get,
      agentos::round58::agentos_incident_to_eval_case_set,
      agentos::round58::agentos_incident_to_eval_case_manage,
      agentos::round59::agentos_memory_classify_on_write_get,
      agentos::round59::agentos_memory_classify_on_write_set,
      agentos::round59::agentos_memory_classify_on_write_manage,
      agentos::round59::agentos_memory_retention_ttl_get,
      agentos::round59::agentos_memory_retention_ttl_set,
      agentos::round59::agentos_memory_retention_ttl_manage,
      agentos::round59::agentos_erasure_propagation_get,
      agentos::round59::agentos_erasure_propagation_set,
      agentos::round59::agentos_erasure_propagation_manage,
      agentos::round59::agentos_erasure_verification_get,
      agentos::round59::agentos_erasure_verification_set,
      agentos::round59::agentos_erasure_verification_manage,
      agentos::round59::agentos_backup_deletion_replay_get,
      agentos::round59::agentos_backup_deletion_replay_set,
      agentos::round59::agentos_backup_deletion_replay_manage,
      agentos::round59::agentos_audit_minimal_personal_get,
      agentos::round59::agentos_audit_minimal_personal_set,
      agentos::round59::agentos_audit_minimal_personal_manage,
      agentos::round59::agentos_memory_owner_isolation_get,
      agentos::round59::agentos_memory_owner_isolation_set,
      agentos::round59::agentos_memory_owner_isolation_manage,
      agentos::round59::agentos_forgetting_strategy_get,
      agentos::round59::agentos_forgetting_strategy_set,
      agentos::round59::agentos_forgetting_strategy_manage,
      agentos::round59::agentos_derived_summary_erasure_get,
      agentos::round59::agentos_derived_summary_erasure_set,
      agentos::round59::agentos_derived_summary_erasure_manage,
      agentos::round59::agentos_consent_memory_write_get,
      agentos::round59::agentos_consent_memory_write_set,
      agentos::round59::agentos_consent_memory_write_manage,
      agentos::round60::agentos_admission_control_get,
      agentos::round60::agentos_admission_control_set,
      agentos::round60::agentos_admission_control_manage,
      agentos::round60::agentos_resource_vector_get,
      agentos::round60::agentos_resource_vector_set,
      agentos::round60::agentos_resource_vector_manage,
      agentos::round60::agentos_quota_ratelimit_separation_get,
      agentos::round60::agentos_quota_ratelimit_separation_set,
      agentos::round60::agentos_quota_ratelimit_separation_manage,
      agentos::round60::agentos_bounded_queue_reject_get,
      agentos::round60::agentos_bounded_queue_reject_set,
      agentos::round60::agentos_bounded_queue_reject_manage,
      agentos::round60::agentos_shed_order_get,
      agentos::round60::agentos_shed_order_set,
      agentos::round60::agentos_shed_order_manage,
      agentos::round60::agentos_priority_aging_get,
      agentos::round60::agentos_priority_aging_set,
      agentos::round60::agentos_priority_aging_manage,
      agentos::round60::agentos_tenant_fair_share_get,
      agentos::round60::agentos_tenant_fair_share_set,
      agentos::round60::agentos_tenant_fair_share_manage,
      agentos::round60::agentos_token_bucket_headroom_get,
      agentos::round60::agentos_token_bucket_headroom_set,
      agentos::round60::agentos_token_bucket_headroom_manage,
      agentos::round60::agentos_backpressure_signal_get,
      agentos::round60::agentos_backpressure_signal_set,
      agentos::round60::agentos_backpressure_signal_manage,
      agentos::round60::agentos_capacity_profile_schedule_get,
      agentos::round60::agentos_capacity_profile_schedule_set,
      agentos::round60::agentos_capacity_profile_schedule_manage,
      agentos::round61::agentos_ai_disclosure_first_get,
      agentos::round61::agentos_ai_disclosure_first_set,
      agentos::round61::agentos_ai_disclosure_first_manage,
      agentos::round61::agentos_synthetic_content_marking_get,
      agentos::round61::agentos_synthetic_content_marking_set,
      agentos::round61::agentos_synthetic_content_marking_manage,
      agentos::round61::agentos_handoff_identity_switch_get,
      agentos::round61::agentos_handoff_identity_switch_set,
      agentos::round61::agentos_handoff_identity_switch_manage,
      agentos::round61::agentos_disclosure_localization_get,
      agentos::round61::agentos_disclosure_localization_set,
      agentos::round61::agentos_disclosure_localization_manage,
      agentos::round61::agentos_disclosure_accessibility_get,
      agentos::round61::agentos_disclosure_accessibility_set,
      agentos::round61::agentos_disclosure_accessibility_manage,
      agentos::round61::agentos_human_handoff_offer_get,
      agentos::round61::agentos_human_handoff_offer_set,
      agentos::round61::agentos_human_handoff_offer_manage,
      agentos::round61::agentos_ai_draft_attribution_get,
      agentos::round61::agentos_ai_draft_attribution_set,
      agentos::round61::agentos_ai_draft_attribution_manage,
      agentos::round61::agentos_deepfake_disclosure_get,
      agentos::round61::agentos_deepfake_disclosure_set,
      agentos::round61::agentos_deepfake_disclosure_manage,
      agentos::round61::agentos_public_interest_text_review_get,
      agentos::round61::agentos_public_interest_text_review_set,
      agentos::round61::agentos_public_interest_text_review_manage,
      agentos::round61::agentos_disclosure_persistence_get,
      agentos::round61::agentos_disclosure_persistence_set,
      agentos::round61::agentos_disclosure_persistence_manage,
      agentos::round62::agentos_aibom_model_inventory_get,
      agentos::round62::agentos_aibom_model_inventory_set,
      agentos::round62::agentos_aibom_model_inventory_manage,
      agentos::round62::agentos_aibom_dataset_lineage_get,
      agentos::round62::agentos_aibom_dataset_lineage_set,
      agentos::round62::agentos_aibom_dataset_lineage_manage,
      agentos::round62::agentos_aibom_license_conflict_get,
      agentos::round62::agentos_aibom_license_conflict_set,
      agentos::round62::agentos_aibom_license_conflict_manage,
      agentos::round62::agentos_aibom_base_lineage_get,
      agentos::round62::agentos_aibom_base_lineage_set,
      agentos::round62::agentos_aibom_base_lineage_manage,
      agentos::round62::agentos_aibom_weight_access_get,
      agentos::round62::agentos_aibom_weight_access_set,
      agentos::round62::agentos_aibom_weight_access_manage,
      agentos::round62::agentos_aibom_tool_chain_get,
      agentos::round62::agentos_aibom_tool_chain_set,
      agentos::round62::agentos_aibom_tool_chain_manage,
      agentos::round62::agentos_aibom_component_hash_get,
      agentos::round62::agentos_aibom_component_hash_set,
      agentos::round62::agentos_aibom_component_hash_manage,
      agentos::round62::agentos_aibom_provider_registry_get,
      agentos::round62::agentos_aibom_provider_registry_set,
      agentos::round62::agentos_aibom_provider_registry_manage,
      agentos::round62::agentos_aibom_freshness_get,
      agentos::round62::agentos_aibom_freshness_set,
      agentos::round62::agentos_aibom_freshness_manage,
      agentos::round62::agentos_aibom_attestation_get,
      agentos::round62::agentos_aibom_attestation_set,
      agentos::round62::agentos_aibom_attestation_manage,
      agentos::round63::agentos_twin_scenario_coverage_get,
      agentos::round63::agentos_twin_scenario_coverage_set,
      agentos::round63::agentos_twin_scenario_coverage_manage,
      agentos::round63::agentos_twin_seed_determinism_get,
      agentos::round63::agentos_twin_seed_determinism_set,
      agentos::round63::agentos_twin_seed_determinism_manage,
      agentos::round63::agentos_twin_shock_injection_get,
      agentos::round63::agentos_twin_shock_injection_set,
      agentos::round63::agentos_twin_shock_injection_manage,
      agentos::round63::agentos_twin_holdout_isolation_get,
      agentos::round63::agentos_twin_holdout_isolation_set,
      agentos::round63::agentos_twin_holdout_isolation_manage,
      agentos::round63::agentos_twin_replay_get,
      agentos::round63::agentos_twin_replay_set,
      agentos::round63::agentos_twin_replay_manage,
      agentos::round63::agentos_twin_oracle_benchmark_get,
      agentos::round63::agentos_twin_oracle_benchmark_set,
      agentos::round63::agentos_twin_oracle_benchmark_manage,
      agentos::round63::agentos_twin_fidelity_get,
      agentos::round63::agentos_twin_fidelity_set,
      agentos::round63::agentos_twin_fidelity_manage,
      agentos::round63::agentos_twin_emergent_capture_get,
      agentos::round63::agentos_twin_emergent_capture_set,
      agentos::round63::agentos_twin_emergent_capture_manage,
      agentos::round63::agentos_twin_long_horizon_get,
      agentos::round63::agentos_twin_long_horizon_set,
      agentos::round63::agentos_twin_long_horizon_manage,
      agentos::round63::agentos_twin_promotion_gate_get,
      agentos::round63::agentos_twin_promotion_gate_set,
      agentos::round63::agentos_twin_promotion_gate_manage,
      agentos::round64::agentos_liability_chain_get,
      agentos::round64::agentos_liability_chain_set,
      agentos::round64::agentos_liability_chain_manage,
      agentos::round64::agentos_liability_deployer_get,
      agentos::round64::agentos_liability_deployer_set,
      agentos::round64::agentos_liability_deployer_manage,
      agentos::round64::agentos_liability_decision_record_get,
      agentos::round64::agentos_liability_decision_record_set,
      agentos::round64::agentos_liability_decision_record_manage,
      agentos::round64::agentos_liability_oversight_proof_get,
      agentos::round64::agentos_liability_oversight_proof_set,
      agentos::round64::agentos_liability_oversight_proof_manage,
      agentos::round64::agentos_liability_promise_registry_get,
      agentos::round64::agentos_liability_promise_registry_set,
      agentos::round64::agentos_liability_promise_registry_manage,
      agentos::round64::agentos_liability_escrow_get,
      agentos::round64::agentos_liability_escrow_set,
      agentos::round64::agentos_liability_escrow_manage,
      agentos::round64::agentos_liability_violation_verify_get,
      agentos::round64::agentos_liability_violation_verify_set,
      agentos::round64::agentos_liability_violation_verify_manage,
      agentos::round64::agentos_liability_insurance_coverage_get,
      agentos::round64::agentos_liability_insurance_coverage_set,
      agentos::round64::agentos_liability_insurance_coverage_manage,
      agentos::round64::agentos_liability_exclusion_review_get,
      agentos::round64::agentos_liability_exclusion_review_set,
      agentos::round64::agentos_liability_exclusion_review_manage,
      agentos::round64::agentos_liability_incident_clock_get,
      agentos::round64::agentos_liability_incident_clock_set,
      agentos::round64::agentos_liability_incident_clock_manage,
      agentos::round65::agentos_vendor_scope_written_get,
      agentos::round65::agentos_vendor_scope_written_set,
      agentos::round65::agentos_vendor_scope_written_manage,
      agentos::round65::agentos_vendor_kill_switch_get,
      agentos::round65::agentos_vendor_kill_switch_set,
      agentos::round65::agentos_vendor_kill_switch_manage,
      agentos::round65::agentos_vendor_audit_export_get,
      agentos::round65::agentos_vendor_audit_export_set,
      agentos::round65::agentos_vendor_audit_export_manage,
      agentos::round65::agentos_vendor_no_training_get,
      agentos::round65::agentos_vendor_no_training_set,
      agentos::round65::agentos_vendor_no_training_manage,
      agentos::round65::agentos_vendor_subprocessor_get,
      agentos::round65::agentos_vendor_subprocessor_set,
      agentos::round65::agentos_vendor_subprocessor_manage,
      agentos::round65::agentos_vendor_outcome_sla_get,
      agentos::round65::agentos_vendor_outcome_sla_set,
      agentos::round65::agentos_vendor_outcome_sla_manage,
      agentos::round65::agentos_vendor_credential_revoke_get,
      agentos::round65::agentos_vendor_credential_revoke_set,
      agentos::round65::agentos_vendor_credential_revoke_manage,
      agentos::round65::agentos_vendor_exit_portability_get,
      agentos::round65::agentos_vendor_exit_portability_set,
      agentos::round65::agentos_vendor_exit_portability_manage,
      agentos::round65::agentos_vendor_certification_get,
      agentos::round65::agentos_vendor_certification_set,
      agentos::round65::agentos_vendor_certification_manage,
      agentos::round65::agentos_vendor_pilot_baseline_get,
      agentos::round65::agentos_vendor_pilot_baseline_set,
      agentos::round65::agentos_vendor_pilot_baseline_manage,
      agentos::round66::agentos_protocol_version_negotiation_get,
      agentos::round66::agentos_protocol_version_negotiation_set,
      agentos::round66::agentos_protocol_version_negotiation_manage,
      agentos::round66::agentos_protocol_tck_pass_get,
      agentos::round66::agentos_protocol_tck_pass_set,
      agentos::round66::agentos_protocol_tck_pass_manage,
      agentos::round66::agentos_protocol_tool_stability_get,
      agentos::round66::agentos_protocol_tool_stability_set,
      agentos::round66::agentos_protocol_tool_stability_manage,
      agentos::round66::agentos_protocol_cache_metadata_get,
      agentos::round66::agentos_protocol_cache_metadata_set,
      agentos::round66::agentos_protocol_cache_metadata_manage,
      agentos::round66::agentos_protocol_auth_discovery_get,
      agentos::round66::agentos_protocol_auth_discovery_set,
      agentos::round66::agentos_protocol_auth_discovery_manage,
      agentos::round66::agentos_protocol_agent_card_lint_get,
      agentos::round66::agentos_protocol_agent_card_lint_set,
      agentos::round66::agentos_protocol_agent_card_lint_manage,
      agentos::round66::agentos_protocol_deprecated_feature_get,
      agentos::round66::agentos_protocol_deprecated_feature_set,
      agentos::round66::agentos_protocol_deprecated_feature_manage,
      agentos::round66::agentos_protocol_cross_runtime_get,
      agentos::round66::agentos_protocol_cross_runtime_set,
      agentos::round66::agentos_protocol_cross_runtime_manage,
      agentos::round66::agentos_protocol_composition_safety_get,
      agentos::round66::agentos_protocol_composition_safety_set,
      agentos::round66::agentos_protocol_composition_safety_manage,
      agentos::round66::agentos_protocol_error_semantics_get,
      agentos::round66::agentos_protocol_error_semantics_set,
      agentos::round66::agentos_protocol_error_semantics_manage,
      agentos::round67::agentos_redress_notice_rights_get,
      agentos::round67::agentos_redress_notice_rights_set,
      agentos::round67::agentos_redress_notice_rights_manage,
      agentos::round67::agentos_redress_explanation_demand_get,
      agentos::round67::agentos_redress_explanation_demand_set,
      agentos::round67::agentos_redress_explanation_demand_manage,
      agentos::round67::agentos_redress_evidence_access_get,
      agentos::round67::agentos_redress_evidence_access_set,
      agentos::round67::agentos_redress_evidence_access_manage,
      agentos::round67::agentos_redress_human_reconsider_get,
      agentos::round67::agentos_redress_human_reconsider_set,
      agentos::round67::agentos_redress_human_reconsider_manage,
      agentos::round67::agentos_redress_interim_protection_get,
      agentos::round67::agentos_redress_interim_protection_set,
      agentos::round67::agentos_redress_interim_protection_manage,
      agentos::round67::agentos_redress_correction_propagation_get,
      agentos::round67::agentos_redress_correction_propagation_set,
      agentos::round67::agentos_redress_correction_propagation_manage,
      agentos::round67::agentos_redress_remedy_authority_get,
      agentos::round67::agentos_redress_remedy_authority_set,
      agentos::round67::agentos_redress_remedy_authority_manage,
      agentos::round67::agentos_redress_appeal_independence_get,
      agentos::round67::agentos_redress_appeal_independence_set,
      agentos::round67::agentos_redress_appeal_independence_manage,
      agentos::round67::agentos_redress_outcome_learning_get,
      agentos::round67::agentos_redress_outcome_learning_set,
      agentos::round67::agentos_redress_outcome_learning_manage,
      agentos::round67::agentos_redress_contest_drill_get,
      agentos::round67::agentos_redress_contest_drill_set,
      agentos::round67::agentos_redress_contest_drill_manage,
      agentos::round68::agentos_retire_review_cadence_get,
      agentos::round68::agentos_retire_review_cadence_set,
      agentos::round68::agentos_retire_review_cadence_manage,
      agentos::round68::agentos_retire_credential_revoke_get,
      agentos::round68::agentos_retire_credential_revoke_set,
      agentos::round68::agentos_retire_credential_revoke_manage,
      agentos::round68::agentos_retire_trigger_removal_get,
      agentos::round68::agentos_retire_trigger_removal_set,
      agentos::round68::agentos_retire_trigger_removal_manage,
      agentos::round68::agentos_retire_memory_archive_get,
      agentos::round68::agentos_retire_memory_archive_set,
      agentos::round68::agentos_retire_memory_archive_manage,
      agentos::round68::agentos_retire_downstream_notice_get,
      agentos::round68::agentos_retire_downstream_notice_set,
      agentos::round68::agentos_retire_downstream_notice_manage,
      agentos::round68::agentos_retire_soft_delete_window_get,
      agentos::round68::agentos_retire_soft_delete_window_set,
      agentos::round68::agentos_retire_soft_delete_window_manage,
      agentos::round68::agentos_retire_instance_confirm_get,
      agentos::round68::agentos_retire_instance_confirm_set,
      agentos::round68::agentos_retire_instance_confirm_manage,
      agentos::round68::agentos_retire_replacement_migration_get,
      agentos::round68::agentos_retire_replacement_migration_set,
      agentos::round68::agentos_retire_replacement_migration_manage,
      agentos::round68::agentos_retire_audit_retention_get,
      agentos::round68::agentos_retire_audit_retention_set,
      agentos::round68::agentos_retire_audit_retention_manage,
      agentos::round68::agentos_retire_zombie_cleanup_get,
      agentos::round68::agentos_retire_zombie_cleanup_set,
      agentos::round68::agentos_retire_zombie_cleanup_manage,
      agentos::round69::agentos_shadow_network_discovery_get,
      agentos::round69::agentos_shadow_network_discovery_set,
      agentos::round69::agentos_shadow_network_discovery_manage,
      agentos::round69::agentos_shadow_oauth_audit_get,
      agentos::round69::agentos_shadow_oauth_audit_set,
      agentos::round69::agentos_shadow_oauth_audit_manage,
      agentos::round69::agentos_shadow_spend_discovery_get,
      agentos::round69::agentos_shadow_spend_discovery_set,
      agentos::round69::agentos_shadow_spend_discovery_manage,
      agentos::round69::agentos_shadow_amnesty_declaration_get,
      agentos::round69::agentos_shadow_amnesty_declaration_set,
      agentos::round69::agentos_shadow_amnesty_declaration_manage,
      agentos::round69::agentos_shadow_owner_assignment_get,
      agentos::round69::agentos_shadow_owner_assignment_set,
      agentos::round69::agentos_shadow_owner_assignment_manage,
      agentos::round69::agentos_shadow_risk_classification_get,
      agentos::round69::agentos_shadow_risk_classification_set,
      agentos::round69::agentos_shadow_risk_classification_manage,
      agentos::round69::agentos_shadow_personal_key_migration_get,
      agentos::round69::agentos_shadow_personal_key_migration_set,
      agentos::round69::agentos_shadow_personal_key_migration_manage,
      agentos::round69::agentos_shadow_disposition_decision_get,
      agentos::round69::agentos_shadow_disposition_decision_set,
      agentos::round69::agentos_shadow_disposition_decision_manage,
      agentos::round69::agentos_shadow_continuous_discovery_get,
      agentos::round69::agentos_shadow_continuous_discovery_set,
      agentos::round69::agentos_shadow_continuous_discovery_manage,
      agentos::round69::agentos_shadow_platform_registration_get,
      agentos::round69::agentos_shadow_platform_registration_set,
      agentos::round69::agentos_shadow_platform_registration_manage,
      agentos::round70::agentos_change_release_bundle_get,
      agentos::round70::agentos_change_release_bundle_set,
      agentos::round70::agentos_change_release_bundle_manage,
      agentos::round70::agentos_change_risk_tiering_get,
      agentos::round70::agentos_change_risk_tiering_set,
      agentos::round70::agentos_change_risk_tiering_manage,
      agentos::round70::agentos_change_prompt_immutability_get,
      agentos::round70::agentos_change_prompt_immutability_set,
      agentos::round70::agentos_change_prompt_immutability_manage,
      agentos::round70::agentos_change_eval_gate_get,
      agentos::round70::agentos_change_eval_gate_set,
      agentos::round70::agentos_change_eval_gate_manage,
      agentos::round70::agentos_change_staging_validation_get,
      agentos::round70::agentos_change_staging_validation_set,
      agentos::round70::agentos_change_staging_validation_manage,
      agentos::round70::agentos_change_canary_rollout_get,
      agentos::round70::agentos_change_canary_rollout_set,
      agentos::round70::agentos_change_canary_rollout_manage,
      agentos::round70::agentos_change_bundle_rollback_get,
      agentos::round70::agentos_change_bundle_rollback_set,
      agentos::round70::agentos_change_bundle_rollback_manage,
      agentos::round70::agentos_change_record_completeness_get,
      agentos::round70::agentos_change_record_completeness_set,
      agentos::round70::agentos_change_record_completeness_manage,
      agentos::round70::agentos_change_run_version_log_get,
      agentos::round70::agentos_change_run_version_log_set,
      agentos::round70::agentos_change_run_version_log_manage,
      agentos::round70::agentos_change_emergency_review_get,
      agentos::round70::agentos_change_emergency_review_set,
      agentos::round70::agentos_change_emergency_review_manage,
      agentos::round71::agentos_cp_scheduler_heartbeat_get,
      agentos::round71::agentos_cp_scheduler_heartbeat_set,
      agentos::round71::agentos_cp_scheduler_heartbeat_manage,
      agentos::round71::agentos_cp_never_scheduled_get,
      agentos::round71::agentos_cp_never_scheduled_set,
      agentos::round71::agentos_cp_never_scheduled_manage,
      agentos::round71::agentos_cp_registry_expiry_get,
      agentos::round71::agentos_cp_registry_expiry_set,
      agentos::round71::agentos_cp_registry_expiry_manage,
      agentos::round71::agentos_cp_dispatch_timeout_get,
      agentos::round71::agentos_cp_dispatch_timeout_set,
      agentos::round71::agentos_cp_dispatch_timeout_manage,
      agentos::round71::agentos_cp_failure_budget_get,
      agentos::round71::agentos_cp_failure_budget_set,
      agentos::round71::agentos_cp_failure_budget_manage,
      agentos::round71::agentos_cp_retry_cost_breaker_get,
      agentos::round71::agentos_cp_retry_cost_breaker_set,
      agentos::round71::agentos_cp_retry_cost_breaker_manage,
      agentos::round71::agentos_cp_gated_autonomy_get,
      agentos::round71::agentos_cp_gated_autonomy_set,
      agentos::round71::agentos_cp_gated_autonomy_manage,
      agentos::round71::agentos_cp_review_absorption_get,
      agentos::round71::agentos_cp_review_absorption_set,
      agentos::round71::agentos_cp_review_absorption_manage,
      agentos::round71::agentos_cp_ops_readiness_get,
      agentos::round71::agentos_cp_ops_readiness_set,
      agentos::round71::agentos_cp_ops_readiness_manage,
      agentos::round71::agentos_cp_control_observability_get,
      agentos::round71::agentos_cp_control_observability_set,
      agentos::round71::agentos_cp_control_observability_manage,
      agentos::round72::agentos_orch_claim_lease_get,
      agentos::round72::agentos_orch_claim_lease_set,
      agentos::round72::agentos_orch_claim_lease_manage,
      agentos::round72::agentos_orch_dedup_key_get,
      agentos::round72::agentos_orch_dedup_key_set,
      agentos::round72::agentos_orch_dedup_key_manage,
      agentos::round72::agentos_orch_workspace_isolation_get,
      agentos::round72::agentos_orch_workspace_isolation_set,
      agentos::round72::agentos_orch_workspace_isolation_manage,
      agentos::round72::agentos_orch_self_grading_get,
      agentos::round72::agentos_orch_self_grading_set,
      agentos::round72::agentos_orch_self_grading_manage,
      agentos::round72::agentos_orch_merge_sweep_get,
      agentos::round72::agentos_orch_merge_sweep_set,
      agentos::round72::agentos_orch_merge_sweep_manage,
      agentos::round72::agentos_orch_scoped_memory_get,
      agentos::round72::agentos_orch_scoped_memory_set,
      agentos::round72::agentos_orch_scoped_memory_manage,
      agentos::round72::agentos_orch_authority_gate_get,
      agentos::round72::agentos_orch_authority_gate_set,
      agentos::round72::agentos_orch_authority_gate_manage,
      agentos::round72::agentos_orch_contract_state_get,
      agentos::round72::agentos_orch_contract_state_set,
      agentos::round72::agentos_orch_contract_state_manage,
      agentos::round72::agentos_orch_context_pollution_get,
      agentos::round72::agentos_orch_context_pollution_set,
      agentos::round72::agentos_orch_context_pollution_manage,
      agentos::round72::agentos_orch_shared_state_write_get,
      agentos::round72::agentos_orch_shared_state_write_set,
      agentos::round72::agentos_orch_shared_state_write_manage,
      agentos::round73::agentos_hand_constraint_disclosure_get,
      agentos::round73::agentos_hand_constraint_disclosure_set,
      agentos::round73::agentos_hand_constraint_disclosure_manage,
      agentos::round73::agentos_hand_underinforming_get,
      agentos::round73::agentos_hand_underinforming_set,
      agentos::round73::agentos_hand_underinforming_manage,
      agentos::round73::agentos_hand_replacement_continuity_get,
      agentos::round73::agentos_hand_replacement_continuity_set,
      agentos::round73::agentos_hand_replacement_continuity_manage,
      agentos::round73::agentos_hand_disclosure_cost_get,
      agentos::round73::agentos_hand_disclosure_cost_set,
      agentos::round73::agentos_hand_disclosure_cost_manage,
      agentos::round73::agentos_hand_handoff_checklist_get,
      agentos::round73::agentos_hand_handoff_checklist_set,
      agentos::round73::agentos_hand_handoff_checklist_manage,
      agentos::round73::agentos_hand_rule_omission_get,
      agentos::round73::agentos_hand_rule_omission_set,
      agentos::round73::agentos_hand_rule_omission_manage,
      agentos::round73::agentos_hand_verbosity_cost_get,
      agentos::round73::agentos_hand_verbosity_cost_set,
      agentos::round73::agentos_hand_verbosity_cost_manage,
      agentos::round73::agentos_hand_diagnostic_sharing_get,
      agentos::round73::agentos_hand_diagnostic_sharing_set,
      agentos::round73::agentos_hand_diagnostic_sharing_manage,
      agentos::round73::agentos_hand_tool_visibility_get,
      agentos::round73::agentos_hand_tool_visibility_set,
      agentos::round73::agentos_hand_tool_visibility_manage,
      agentos::round73::agentos_hand_handoff_rounds_get,
      agentos::round73::agentos_hand_handoff_rounds_set,
      agentos::round73::agentos_hand_handoff_rounds_manage,
      agentos::round74::agentos_ctx_working_memory_get,
      agentos::round74::agentos_ctx_working_memory_set,
      agentos::round74::agentos_ctx_working_memory_manage,
      agentos::round74::agentos_ctx_task_contract_get,
      agentos::round74::agentos_ctx_task_contract_set,
      agentos::round74::agentos_ctx_task_contract_manage,
      agentos::round74::agentos_ctx_eocc_compaction_get,
      agentos::round74::agentos_ctx_eocc_compaction_set,
      agentos::round74::agentos_ctx_eocc_compaction_manage,
      agentos::round74::agentos_ctx_single_action_compaction_get,
      agentos::round74::agentos_ctx_single_action_compaction_set,
      agentos::round74::agentos_ctx_single_action_compaction_manage,
      agentos::round74::agentos_ctx_evidence_retention_get,
      agentos::round74::agentos_ctx_evidence_retention_set,
      agentos::round74::agentos_ctx_evidence_retention_manage,
      agentos::round74::agentos_ctx_window_sizing_get,
      agentos::round74::agentos_ctx_window_sizing_set,
      agentos::round74::agentos_ctx_window_sizing_manage,
      agentos::round74::agentos_ctx_jit_retrieval_get,
      agentos::round74::agentos_ctx_jit_retrieval_set,
      agentos::round74::agentos_ctx_jit_retrieval_manage,
      agentos::round74::agentos_ctx_structured_notes_get,
      agentos::round74::agentos_ctx_structured_notes_set,
      agentos::round74::agentos_ctx_structured_notes_manage,
      agentos::round74::agentos_ctx_subagent_clean_window_get,
      agentos::round74::agentos_ctx_subagent_clean_window_set,
      agentos::round74::agentos_ctx_subagent_clean_window_manage,
      agentos::round74::agentos_ctx_slice_budget_get,
      agentos::round74::agentos_ctx_slice_budget_set,
      agentos::round74::agentos_ctx_slice_budget_manage,
      agentos::round75::agentos_mem_acted_on_rate_get,
      agentos::round75::agentos_mem_acted_on_rate_set,
      agentos::round75::agentos_mem_acted_on_rate_manage,
      agentos::round75::agentos_mem_fact_overwrite_get,
      agentos::round75::agentos_mem_fact_overwrite_set,
      agentos::round75::agentos_mem_fact_overwrite_manage,
      agentos::round75::agentos_mem_grep_retrieval_get,
      agentos::round75::agentos_mem_grep_retrieval_set,
      agentos::round75::agentos_mem_grep_retrieval_manage,
      agentos::round75::agentos_mem_vendor_benchmark_get,
      agentos::round75::agentos_mem_vendor_benchmark_set,
      agentos::round75::agentos_mem_vendor_benchmark_manage,
      agentos::round75::agentos_mem_implementation_swap_get,
      agentos::round75::agentos_mem_implementation_swap_set,
      agentos::round75::agentos_mem_implementation_swap_manage,
      agentos::round75::agentos_mem_changed_fact_get,
      agentos::round75::agentos_mem_changed_fact_set,
      agentos::round75::agentos_mem_changed_fact_manage,
      agentos::round75::agentos_mem_combined_retrieval_get,
      agentos::round75::agentos_mem_combined_retrieval_set,
      agentos::round75::agentos_mem_combined_retrieval_manage,
      agentos::round75::agentos_mem_background_tidy_get,
      agentos::round75::agentos_mem_background_tidy_set,
      agentos::round75::agentos_mem_background_tidy_manage,
      agentos::round75::agentos_mem_technique_measurement_get,
      agentos::round75::agentos_mem_technique_measurement_set,
      agentos::round75::agentos_mem_technique_measurement_manage,
      agentos::round75::agentos_mem_repo_context_file_get,
      agentos::round75::agentos_mem_repo_context_file_set,
      agentos::round75::agentos_mem_repo_context_file_manage,
      agentos::round76::agentos_skill_negative_example_get,
      agentos::round76::agentos_skill_negative_example_set,
      agentos::round76::agentos_skill_negative_example_manage,
      agentos::round76::agentos_skill_trigger_rate_get,
      agentos::round76::agentos_skill_trigger_rate_set,
      agentos::round76::agentos_skill_trigger_rate_manage,
      agentos::round76::agentos_skill_three_file_separation_get,
      agentos::round76::agentos_skill_three_file_separation_set,
      agentos::round76::agentos_skill_three_file_separation_manage,
      agentos::round76::agentos_skill_instruction_altitude_get,
      agentos::round76::agentos_skill_instruction_altitude_set,
      agentos::round76::agentos_skill_instruction_altitude_manage,
      agentos::round76::agentos_skill_progressive_disclosure_get,
      agentos::round76::agentos_skill_progressive_disclosure_set,
      agentos::round76::agentos_skill_progressive_disclosure_manage,
      agentos::round76::agentos_skill_eval_accuracy_get,
      agentos::round76::agentos_skill_eval_accuracy_set,
      agentos::round76::agentos_skill_eval_accuracy_manage,
      agentos::round76::agentos_skill_convention_concise_get,
      agentos::round76::agentos_skill_convention_concise_set,
      agentos::round76::agentos_skill_convention_concise_manage,
      agentos::round76::agentos_skill_procedural_recipe_get,
      agentos::round76::agentos_skill_procedural_recipe_set,
      agentos::round76::agentos_skill_procedural_recipe_manage,
      agentos::round76::agentos_skill_memory_consolidation_get,
      agentos::round76::agentos_skill_memory_consolidation_set,
      agentos::round76::agentos_skill_memory_consolidation_manage,
      agentos::round76::agentos_skill_routing_contract_get,
      agentos::round76::agentos_skill_routing_contract_set,
      agentos::round76::agentos_skill_routing_contract_manage,
      agentos::round77::agentos_sec_indirect_injection_get,
      agentos::round77::agentos_sec_indirect_injection_set,
      agentos::round77::agentos_sec_indirect_injection_manage,
      agentos::round77::agentos_sec_tool_poisoning_get,
      agentos::round77::agentos_sec_tool_poisoning_set,
      agentos::round77::agentos_sec_tool_poisoning_manage,
      agentos::round77::agentos_sec_approval_forgery_get,
      agentos::round77::agentos_sec_approval_forgery_set,
      agentos::round77::agentos_sec_approval_forgery_manage,
      agentos::round77::agentos_sec_self_config_write_get,
      agentos::round77::agentos_sec_self_config_write_set,
      agentos::round77::agentos_sec_self_config_write_manage,
      agentos::round77::agentos_sec_git_hooks_guard_get,
      agentos::round77::agentos_sec_git_hooks_guard_set,
      agentos::round77::agentos_sec_git_hooks_guard_manage,
      agentos::round77::agentos_sec_cross_agent_boundary_get,
      agentos::round77::agentos_sec_cross_agent_boundary_set,
      agentos::round77::agentos_sec_cross_agent_boundary_manage,
      agentos::round77::agentos_sec_remote_tunnel_get,
      agentos::round77::agentos_sec_remote_tunnel_set,
      agentos::round77::agentos_sec_remote_tunnel_manage,
      agentos::round77::agentos_sec_history_forgery_get,
      agentos::round77::agentos_sec_history_forgery_set,
      agentos::round77::agentos_sec_history_forgery_manage,
      agentos::round77::agentos_sec_adaptive_attack_get,
      agentos::round77::agentos_sec_adaptive_attack_set,
      agentos::round77::agentos_sec_adaptive_attack_manage,
      agentos::round77::agentos_sec_defense_depth_get,
      agentos::round77::agentos_sec_defense_depth_set,
      agentos::round77::agentos_sec_defense_depth_manage,
      agentos::round78::agentos_mcp_definition_hash_pin_get,
      agentos::round78::agentos_mcp_definition_hash_pin_set,
      agentos::round78::agentos_mcp_definition_hash_pin_manage,
      agentos::round78::agentos_mcp_rug_pull_get,
      agentos::round78::agentos_mcp_rug_pull_set,
      agentos::round78::agentos_mcp_rug_pull_manage,
      agentos::round78::agentos_mcp_annotation_hint_get,
      agentos::round78::agentos_mcp_annotation_hint_set,
      agentos::round78::agentos_mcp_annotation_hint_manage,
      agentos::round78::agentos_mcp_local_launch_command_get,
      agentos::round78::agentos_mcp_local_launch_command_set,
      agentos::round78::agentos_mcp_local_launch_command_manage,
      agentos::round78::agentos_mcp_bind_address_get,
      agentos::round78::agentos_mcp_bind_address_set,
      agentos::round78::agentos_mcp_bind_address_manage,
      agentos::round78::agentos_mcp_server_auth_get,
      agentos::round78::agentos_mcp_server_auth_set,
      agentos::round78::agentos_mcp_server_auth_manage,
      agentos::round78::agentos_mcp_result_scan_get,
      agentos::round78::agentos_mcp_result_scan_set,
      agentos::round78::agentos_mcp_result_scan_manage,
      agentos::round78::agentos_mcp_service_privilege_get,
      agentos::round78::agentos_mcp_service_privilege_set,
      agentos::round78::agentos_mcp_service_privilege_manage,
      agentos::round78::agentos_mcp_project_autoexec_get,
      agentos::round78::agentos_mcp_project_autoexec_set,
      agentos::round78::agentos_mcp_project_autoexec_manage,
      agentos::round78::agentos_mcp_malicious_detection_get,
      agentos::round78::agentos_mcp_malicious_detection_set,
      agentos::round78::agentos_mcp_malicious_detection_manage,
      agentos::round79::agentos_cost_cache_write_share_get,
      agentos::round79::agentos_cost_cache_write_share_set,
      agentos::round79::agentos_cost_cache_write_share_manage,
      agentos::round79::agentos_cost_sticky_routing_get,
      agentos::round79::agentos_cost_sticky_routing_set,
      agentos::round79::agentos_cost_sticky_routing_manage,
      agentos::round79::agentos_cost_cache_breakeven_get,
      agentos::round79::agentos_cost_cache_breakeven_set,
      agentos::round79::agentos_cost_cache_breakeven_manage,
      agentos::round79::agentos_cost_prefix_ordering_get,
      agentos::round79::agentos_cost_prefix_ordering_set,
      agentos::round79::agentos_cost_prefix_ordering_manage,
      agentos::round79::agentos_cost_escalation_double_get,
      agentos::round79::agentos_cost_escalation_double_set,
      agentos::round79::agentos_cost_escalation_double_manage,
      agentos::round79::agentos_cost_router_fee_get,
      agentos::round79::agentos_cost_router_fee_set,
      agentos::round79::agentos_cost_router_fee_manage,
      agentos::round79::agentos_cost_batch_api_get,
      agentos::round79::agentos_cost_batch_api_set,
      agentos::round79::agentos_cost_batch_api_manage,
      agentos::round79::agentos_cost_per_successful_task_get,
      agentos::round79::agentos_cost_per_successful_task_set,
      agentos::round79::agentos_cost_per_successful_task_manage,
      agentos::round79::agentos_cost_loop_multiplier_get,
      agentos::round79::agentos_cost_loop_multiplier_set,
      agentos::round79::agentos_cost_loop_multiplier_manage,
      agentos::round79::agentos_cost_system_prompt_cache_get,
      agentos::round79::agentos_cost_system_prompt_cache_set,
      agentos::round79::agentos_cost_system_prompt_cache_manage,
      agentos::round80::agentos_ovr_catch_probability_get,
      agentos::round80::agentos_ovr_catch_probability_set,
      agentos::round80::agentos_ovr_catch_probability_manage,
      agentos::round80::agentos_ovr_attention_volume_get,
      agentos::round80::agentos_ovr_attention_volume_set,
      agentos::round80::agentos_ovr_attention_volume_manage,
      agentos::round80::agentos_ovr_vigilance_decay_get,
      agentos::round80::agentos_ovr_vigilance_decay_set,
      agentos::round80::agentos_ovr_vigilance_decay_manage,
      agentos::round80::agentos_ovr_deskilling_get,
      agentos::round80::agentos_ovr_deskilling_set,
      agentos::round80::agentos_ovr_deskilling_manage,
      agentos::round80::agentos_ovr_canary_probe_get,
      agentos::round80::agentos_ovr_canary_probe_set,
      agentos::round80::agentos_ovr_canary_probe_manage,
      agentos::round80::agentos_ovr_expected_loss_gate_get,
      agentos::round80::agentos_ovr_expected_loss_gate_set,
      agentos::round80::agentos_ovr_expected_loss_gate_manage,
      agentos::round80::agentos_ovr_batch_review_get,
      agentos::round80::agentos_ovr_batch_review_set,
      agentos::round80::agentos_ovr_batch_review_manage,
      agentos::round80::agentos_ovr_precommitment_get,
      agentos::round80::agentos_ovr_precommitment_set,
      agentos::round80::agentos_ovr_precommitment_manage,
      agentos::round80::agentos_ovr_approval_training_signal_get,
      agentos::round80::agentos_ovr_approval_training_signal_set,
      agentos::round80::agentos_ovr_approval_training_signal_manage,
      agentos::round80::agentos_ovr_approval_theater_get,
      agentos::round80::agentos_ovr_approval_theater_set,
      agentos::round80::agentos_ovr_approval_theater_manage,
      agentos::round81::agentos_att_attention_budget_get,
      agentos::round81::agentos_att_attention_budget_set,
      agentos::round81::agentos_att_attention_budget_manage,
      agentos::round81::agentos_att_reversibility_tier_get,
      agentos::round81::agentos_att_reversibility_tier_set,
      agentos::round81::agentos_att_reversibility_tier_manage,
      agentos::round81::agentos_att_async_approval_get,
      agentos::round81::agentos_att_async_approval_set,
      agentos::round81::agentos_att_async_approval_manage,
      agentos::round81::agentos_att_state_serialization_get,
      agentos::round81::agentos_att_state_serialization_set,
      agentos::round81::agentos_att_state_serialization_manage,
      agentos::round81::agentos_att_exception_oversight_get,
      agentos::round81::agentos_att_exception_oversight_set,
      agentos::round81::agentos_att_exception_oversight_manage,
      agentos::round81::agentos_att_approval_quality_get,
      agentos::round81::agentos_att_approval_quality_set,
      agentos::round81::agentos_att_approval_quality_manage,
      agentos::round81::agentos_att_cumulative_exposure_get,
      agentos::round81::agentos_att_cumulative_exposure_set,
      agentos::round81::agentos_att_cumulative_exposure_manage,
      agentos::round81::agentos_att_oversight_modes_get,
      agentos::round81::agentos_att_oversight_modes_set,
      agentos::round81::agentos_att_oversight_modes_manage,
      agentos::round81::agentos_att_plan_level_review_get,
      agentos::round81::agentos_att_plan_level_review_set,
      agentos::round81::agentos_att_plan_level_review_manage,
      agentos::round81::agentos_att_infra_boundary_get,
      agentos::round81::agentos_att_infra_boundary_set,
      agentos::round81::agentos_att_infra_boundary_manage,
      agentos::round82::agentos_obs_tool_selection_accuracy_get,
      agentos::round82::agentos_obs_tool_selection_accuracy_set,
      agentos::round82::agentos_obs_tool_selection_accuracy_manage,
      agentos::round82::agentos_obs_task_completion_get,
      agentos::round82::agentos_obs_task_completion_set,
      agentos::round82::agentos_obs_task_completion_manage,
      agentos::round82::agentos_obs_recursive_loop_get,
      agentos::round82::agentos_obs_recursive_loop_set,
      agentos::round82::agentos_obs_recursive_loop_manage,
      agentos::round82::agentos_obs_cost_drift_get,
      agentos::round82::agentos_obs_cost_drift_set,
      agentos::round82::agentos_obs_cost_drift_manage,
      agentos::round82::agentos_obs_hallucination_rate_get,
      agentos::round82::agentos_obs_hallucination_rate_set,
      agentos::round82::agentos_obs_hallucination_rate_manage,
      agentos::round82::agentos_obs_http200_failure_get,
      agentos::round82::agentos_obs_http200_failure_set,
      agentos::round82::agentos_obs_http200_failure_manage,
      agentos::round82::agentos_obs_empty_tool_result_get,
      agentos::round82::agentos_obs_empty_tool_result_set,
      agentos::round82::agentos_obs_empty_tool_result_manage,
      agentos::round82::agentos_obs_annotation_queue_get,
      agentos::round82::agentos_obs_annotation_queue_set,
      agentos::round82::agentos_obs_annotation_queue_manage,
      agentos::round82::agentos_obs_incident_loop_get,
      agentos::round82::agentos_obs_incident_loop_set,
      agentos::round82::agentos_obs_incident_loop_manage,
      agentos::round82::agentos_obs_decision_graph_get,
      agentos::round82::agentos_obs_decision_graph_set,
      agentos::round82::agentos_obs_decision_graph_manage,
      agentos::round83::agentos_lin_snapshot_pin_get,
      agentos::round83::agentos_lin_snapshot_pin_set,
      agentos::round83::agentos_lin_snapshot_pin_manage,
      agentos::round83::agentos_lin_content_address_get,
      agentos::round83::agentos_lin_content_address_set,
      agentos::round83::agentos_lin_content_address_manage,
      agentos::round83::agentos_lin_schema_version_get,
      agentos::round83::agentos_lin_schema_version_set,
      agentos::round83::agentos_lin_schema_version_manage,
      agentos::round83::agentos_lin_transform_lineage_get,
      agentos::round83::agentos_lin_transform_lineage_set,
      agentos::round83::agentos_lin_transform_lineage_manage,
      agentos::round83::agentos_lin_point_in_time_get,
      agentos::round83::agentos_lin_point_in_time_set,
      agentos::round83::agentos_lin_point_in_time_manage,
      agentos::round83::agentos_lin_backfill_version_get,
      agentos::round83::agentos_lin_backfill_version_set,
      agentos::round83::agentos_lin_backfill_version_manage,
      agentos::round83::agentos_lin_semantic_context_get,
      agentos::round83::agentos_lin_semantic_context_set,
      agentos::round83::agentos_lin_semantic_context_manage,
      agentos::round83::agentos_lin_impact_analysis_get,
      agentos::round83::agentos_lin_impact_analysis_set,
      agentos::round83::agentos_lin_impact_analysis_manage,
      agentos::round83::agentos_lin_label_version_get,
      agentos::round83::agentos_lin_label_version_set,
      agentos::round83::agentos_lin_label_version_manage,
      agentos::round83::agentos_lin_reproduce_check_get,
      agentos::round83::agentos_lin_reproduce_check_set,
      agentos::round83::agentos_lin_reproduce_check_manage,
      agentos::round84::agentos_sout_syntax_layer_get,
      agentos::round84::agentos_sout_syntax_layer_set,
      agentos::round84::agentos_sout_syntax_layer_manage,
      agentos::round84::agentos_sout_schema_layer_get,
      agentos::round84::agentos_sout_schema_layer_set,
      agentos::round84::agentos_sout_schema_layer_manage,
      agentos::round84::agentos_sout_semantic_layer_get,
      agentos::round84::agentos_sout_semantic_layer_set,
      agentos::round84::agentos_sout_semantic_layer_manage,
      agentos::round84::agentos_sout_salvage_step_get,
      agentos::round84::agentos_sout_salvage_step_set,
      agentos::round84::agentos_sout_salvage_step_manage,
      agentos::round84::agentos_sout_retry_feedback_get,
      agentos::round84::agentos_sout_retry_feedback_set,
      agentos::round84::agentos_sout_retry_feedback_manage,
      agentos::round84::agentos_sout_cross_step_get,
      agentos::round84::agentos_sout_cross_step_set,
      agentos::round84::agentos_sout_cross_step_manage,
      agentos::round84::agentos_sout_truncation_get,
      agentos::round84::agentos_sout_truncation_set,
      agentos::round84::agentos_sout_truncation_manage,
      agentos::round84::agentos_sout_dead_letter_get,
      agentos::round84::agentos_sout_dead_letter_set,
      agentos::round84::agentos_sout_dead_letter_manage,
      agentos::round84::agentos_sout_refusal_kind_get,
      agentos::round84::agentos_sout_refusal_kind_set,
      agentos::round84::agentos_sout_refusal_kind_manage,
      agentos::round84::agentos_sout_repair_log_get,
      agentos::round84::agentos_sout_repair_log_set,
      agentos::round84::agentos_sout_repair_log_manage,
      agentos::round85::agentos_chaos_crash_fault_get,
      agentos::round85::agentos_chaos_crash_fault_set,
      agentos::round85::agentos_chaos_crash_fault_manage,
      agentos::round85::agentos_chaos_omission_fault_get,
      agentos::round85::agentos_chaos_omission_fault_set,
      agentos::round85::agentos_chaos_omission_fault_manage,
      agentos::round85::agentos_chaos_value_fault_get,
      agentos::round85::agentos_chaos_value_fault_set,
      agentos::round85::agentos_chaos_value_fault_manage,
      agentos::round85::agentos_chaos_trigger_verify_get,
      agentos::round85::agentos_chaos_trigger_verify_set,
      agentos::round85::agentos_chaos_trigger_verify_manage,
      agentos::round85::agentos_chaos_burst_pattern_get,
      agentos::round85::agentos_chaos_burst_pattern_set,
      agentos::round85::agentos_chaos_burst_pattern_manage,
      agentos::round85::agentos_chaos_rate_limit_get,
      agentos::round85::agentos_chaos_rate_limit_set,
      agentos::round85::agentos_chaos_rate_limit_manage,
      agentos::round85::agentos_chaos_cascade_drop_get,
      agentos::round85::agentos_chaos_cascade_drop_set,
      agentos::round85::agentos_chaos_cascade_drop_manage,
      agentos::round85::agentos_chaos_diagnosis_get,
      agentos::round85::agentos_chaos_diagnosis_set,
      agentos::round85::agentos_chaos_diagnosis_manage,
      agentos::round85::agentos_chaos_silent_200_get,
      agentos::round85::agentos_chaos_silent_200_set,
      agentos::round85::agentos_chaos_silent_200_manage,
      agentos::round85::agentos_chaos_recovery_path_get,
      agentos::round85::agentos_chaos_recovery_path_set,
      agentos::round85::agentos_chaos_recovery_path_manage,
      agentos::round86::agentos_inj_indirect_rag_get,
      agentos::round86::agentos_inj_indirect_rag_set,
      agentos::round86::agentos_inj_indirect_rag_manage,
      agentos::round86::agentos_inj_tool_hijack_get,
      agentos::round86::agentos_inj_tool_hijack_set,
      agentos::round86::agentos_inj_tool_hijack_manage,
      agentos::round86::agentos_inj_benign_fpr_get,
      agentos::round86::agentos_inj_benign_fpr_set,
      agentos::round86::agentos_inj_benign_fpr_manage,
      agentos::round86::agentos_inj_target_admission_get,
      agentos::round86::agentos_inj_target_admission_set,
      agentos::round86::agentos_inj_target_admission_manage,
      agentos::round86::agentos_inj_sanitizer_get,
      agentos::round86::agentos_inj_sanitizer_set,
      agentos::round86::agentos_inj_sanitizer_manage,
      agentos::round86::agentos_inj_span_veto_get,
      agentos::round86::agentos_inj_span_veto_set,
      agentos::round86::agentos_inj_span_veto_manage,
      agentos::round86::agentos_inj_datamarking_get,
      agentos::round86::agentos_inj_datamarking_set,
      agentos::round86::agentos_inj_datamarking_manage,
      agentos::round86::agentos_inj_stripped_classifier_get,
      agentos::round86::agentos_inj_stripped_classifier_set,
      agentos::round86::agentos_inj_stripped_classifier_manage,
      agentos::round86::agentos_inj_adaptive_attack_get,
      agentos::round86::agentos_inj_adaptive_attack_set,
      agentos::round86::agentos_inj_adaptive_attack_manage,
      agentos::round86::agentos_inj_embedded_context_get,
      agentos::round86::agentos_inj_embedded_context_set,
      agentos::round86::agentos_inj_embedded_context_manage,
      agentos::round87::agentos_inf_ttft_budget_get,
      agentos::round87::agentos_inf_ttft_budget_set,
      agentos::round87::agentos_inf_ttft_budget_manage,
      agentos::round87::agentos_inf_tpot_budget_get,
      agentos::round87::agentos_inf_tpot_budget_set,
      agentos::round87::agentos_inf_tpot_budget_manage,
      agentos::round87::agentos_inf_continuous_batch_get,
      agentos::round87::agentos_inf_continuous_batch_set,
      agentos::round87::agentos_inf_continuous_batch_manage,
      agentos::round87::agentos_inf_paged_kv_get,
      agentos::round87::agentos_inf_paged_kv_set,
      agentos::round87::agentos_inf_paged_kv_manage,
      agentos::round87::agentos_inf_speculative_decode_get,
      agentos::round87::agentos_inf_speculative_decode_set,
      agentos::round87::agentos_inf_speculative_decode_manage,
      agentos::round87::agentos_inf_quantization_get,
      agentos::round87::agentos_inf_quantization_set,
      agentos::round87::agentos_inf_quantization_manage,
      agentos::round87::agentos_inf_prefix_cache_get,
      agentos::round87::agentos_inf_prefix_cache_set,
      agentos::round87::agentos_inf_prefix_cache_manage,
      agentos::round87::agentos_inf_disaggregation_get,
      agentos::round87::agentos_inf_disaggregation_set,
      agentos::round87::agentos_inf_disaggregation_manage,
      agentos::round87::agentos_inf_kv_quant_get,
      agentos::round87::agentos_inf_kv_quant_set,
      agentos::round87::agentos_inf_kv_quant_manage,
      agentos::round87::agentos_inf_output_length_get,
      agentos::round87::agentos_inf_output_length_set,
      agentos::round87::agentos_inf_output_length_manage,
      agentos::round88::agentos_mem_sleep_consolidation_get,
      agentos::round88::agentos_mem_sleep_consolidation_set,
      agentos::round88::agentos_mem_sleep_consolidation_manage,
      agentos::round88::agentos_mem_interference_forget_get,
      agentos::round88::agentos_mem_interference_forget_set,
      agentos::round88::agentos_mem_interference_forget_manage,
      agentos::round88::agentos_mem_engram_maturation_get,
      agentos::round88::agentos_mem_engram_maturation_set,
      agentos::round88::agentos_mem_engram_maturation_manage,
      agentos::round88::agentos_mem_reconsolidation_get,
      agentos::round88::agentos_mem_reconsolidation_set,
      agentos::round88::agentos_mem_reconsolidation_manage,
      agentos::round88::agentos_mem_multi_cue_get,
      agentos::round88::agentos_mem_multi_cue_set,
      agentos::round88::agentos_mem_multi_cue_manage,
      agentos::round88::agentos_mem_degenerate_forget_get,
      agentos::round88::agentos_mem_degenerate_forget_set,
      agentos::round88::agentos_mem_degenerate_forget_manage,
      agentos::round88::agentos_mem_cross_level_get,
      agentos::round88::agentos_mem_cross_level_set,
      agentos::round88::agentos_mem_cross_level_manage,
      agentos::round88::agentos_mem_governed_consolidation_get,
      agentos::round88::agentos_mem_governed_consolidation_set,
      agentos::round88::agentos_mem_governed_consolidation_manage,
      agentos::round88::agentos_mem_faulty_consolidation_get,
      agentos::round88::agentos_mem_faulty_consolidation_set,
      agentos::round88::agentos_mem_faulty_consolidation_manage,
      agentos::round88::agentos_mem_episodic_retention_get,
      agentos::round88::agentos_mem_episodic_retention_set,
      agentos::round88::agentos_mem_episodic_retention_manage,
      agentos::round89::agentos_fv_intent_formalization_get,
      agentos::round89::agentos_fv_intent_formalization_set,
      agentos::round89::agentos_fv_intent_formalization_manage,
      agentos::round89::agentos_fv_precondition_chain_get,
      agentos::round89::agentos_fv_precondition_chain_set,
      agentos::round89::agentos_fv_precondition_chain_manage,
      agentos::round89::agentos_fv_postcondition_check_get,
      agentos::round89::agentos_fv_postcondition_check_set,
      agentos::round89::agentos_fv_postcondition_check_manage,
      agentos::round89::agentos_fv_plan_verification_get,
      agentos::round89::agentos_fv_plan_verification_set,
      agentos::round89::agentos_fv_plan_verification_manage,
      agentos::round89::agentos_fv_conformance_criterion_get,
      agentos::round89::agentos_fv_conformance_criterion_set,
      agentos::round89::agentos_fv_conformance_criterion_manage,
      agentos::round89::agentos_fv_compound_fault_get,
      agentos::round89::agentos_fv_compound_fault_set,
      agentos::round89::agentos_fv_compound_fault_manage,
      agentos::round89::agentos_fv_proof_of_execution_get,
      agentos::round89::agentos_fv_proof_of_execution_set,
      agentos::round89::agentos_fv_proof_of_execution_manage,
      agentos::round89::agentos_fv_null_effect_deny_get,
      agentos::round89::agentos_fv_null_effect_deny_set,
      agentos::round89::agentos_fv_null_effect_deny_manage,
      agentos::round89::agentos_fv_recovery_guidance_get,
      agentos::round89::agentos_fv_recovery_guidance_set,
      agentos::round89::agentos_fv_recovery_guidance_manage,
      agentos::round89::agentos_fv_required_followup_get,
      agentos::round89::agentos_fv_required_followup_set,
      agentos::round89::agentos_fv_required_followup_manage,
      agentos::round90::agentos_mm_mirage_detection_get,
      agentos::round90::agentos_mm_mirage_detection_set,
      agentos::round90::agentos_mm_mirage_detection_manage,
      agentos::round90::agentos_mm_identifier_anonymization_get,
      agentos::round90::agentos_mm_identifier_anonymization_set,
      agentos::round90::agentos_mm_identifier_anonymization_manage,
      agentos::round90::agentos_mm_blank_refusal_get,
      agentos::round90::agentos_mm_blank_refusal_set,
      agentos::round90::agentos_mm_blank_refusal_manage,
      agentos::round90::agentos_mm_false_refusal_get,
      agentos::round90::agentos_mm_false_refusal_set,
      agentos::round90::agentos_mm_false_refusal_manage,
      agentos::round90::agentos_mm_visual_citation_get,
      agentos::round90::agentos_mm_visual_citation_set,
      agentos::round90::agentos_mm_visual_citation_manage,
      agentos::round90::agentos_mm_cross_modal_consistency_get,
      agentos::round90::agentos_mm_cross_modal_consistency_set,
      agentos::round90::agentos_mm_cross_modal_consistency_manage,
      agentos::round90::agentos_mm_ocr_confidence_get,
      agentos::round90::agentos_mm_ocr_confidence_set,
      agentos::round90::agentos_mm_ocr_confidence_manage,
      agentos::round90::agentos_mm_layout_grounding_get,
      agentos::round90::agentos_mm_layout_grounding_set,
      agentos::round90::agentos_mm_layout_grounding_manage,
      agentos::round90::agentos_mm_temporal_grounding_get,
      agentos::round90::agentos_mm_temporal_grounding_set,
      agentos::round90::agentos_mm_temporal_grounding_manage,
      agentos::round90::agentos_mm_modality_dropout_get,
      agentos::round90::agentos_mm_modality_dropout_set,
      agentos::round90::agentos_mm_modality_dropout_manage,
      agentos::round91::agentos_mkt_sequential_auction_get,
      agentos::round91::agentos_mkt_sequential_auction_set,
      agentos::round91::agentos_mkt_sequential_auction_manage,
      agentos::round91::agentos_mkt_bid_shading_get,
      agentos::round91::agentos_mkt_bid_shading_set,
      agentos::round91::agentos_mkt_bid_shading_manage,
      agentos::round91::agentos_mkt_imperfect_competition_get,
      agentos::round91::agentos_mkt_imperfect_competition_set,
      agentos::round91::agentos_mkt_imperfect_competition_manage,
      agentos::round91::agentos_mkt_price_of_anarchy_get,
      agentos::round91::agentos_mkt_price_of_anarchy_set,
      agentos::round91::agentos_mkt_price_of_anarchy_manage,
      agentos::round91::agentos_mkt_credit_assignment_get,
      agentos::round91::agentos_mkt_credit_assignment_set,
      agentos::round91::agentos_mkt_credit_assignment_manage,
      agentos::round91::agentos_mkt_expected_value_bid_get,
      agentos::round91::agentos_mkt_expected_value_bid_set,
      agentos::round91::agentos_mkt_expected_value_bid_manage,
      agentos::round91::agentos_mkt_collusion_detection_get,
      agentos::round91::agentos_mkt_collusion_detection_set,
      agentos::round91::agentos_mkt_collusion_detection_manage,
      agentos::round91::agentos_mkt_budget_feasibility_get,
      agentos::round91::agentos_mkt_budget_feasibility_set,
      agentos::round91::agentos_mkt_budget_feasibility_manage,
      agentos::round91::agentos_mkt_market_thickness_get,
      agentos::round91::agentos_mkt_market_thickness_set,
      agentos::round91::agentos_mkt_market_thickness_manage,
      agentos::round91::agentos_mkt_settlement_integrity_get,
      agentos::round91::agentos_mkt_settlement_integrity_set,
      agentos::round91::agentos_mkt_settlement_integrity_manage,
      agentos::round92::agentos_lh_hierarchical_decomposition_get,
      agentos::round92::agentos_lh_hierarchical_decomposition_set,
      agentos::round92::agentos_lh_hierarchical_decomposition_manage,
      agentos::round92::agentos_lh_replanning_loop_get,
      agentos::round92::agentos_lh_replanning_loop_set,
      agentos::round92::agentos_lh_replanning_loop_manage,
      agentos::round92::agentos_lh_milestone_gate_get,
      agentos::round92::agentos_lh_milestone_gate_set,
      agentos::round92::agentos_lh_milestone_gate_manage,
      agentos::round92::agentos_lh_goal_drift_guard_get,
      agentos::round92::agentos_lh_goal_drift_guard_set,
      agentos::round92::agentos_lh_goal_drift_guard_manage,
      agentos::round92::agentos_lh_lookahead_planning_get,
      agentos::round92::agentos_lh_lookahead_planning_set,
      agentos::round92::agentos_lh_lookahead_planning_manage,
      agentos::round92::agentos_lh_receding_commitment_get,
      agentos::round92::agentos_lh_receding_commitment_set,
      agentos::round92::agentos_lh_receding_commitment_manage,
      agentos::round92::agentos_lh_goal_anchoring_get,
      agentos::round92::agentos_lh_goal_anchoring_set,
      agentos::round92::agentos_lh_goal_anchoring_manage,
      agentos::round92::agentos_lh_constraint_tracking_get,
      agentos::round92::agentos_lh_constraint_tracking_set,
      agentos::round92::agentos_lh_constraint_tracking_manage,
      agentos::round92::agentos_lh_reliability_horizon_get,
      agentos::round92::agentos_lh_reliability_horizon_set,
      agentos::round92::agentos_lh_reliability_horizon_manage,
      agentos::round92::agentos_lh_subplanning_error_get,
      agentos::round92::agentos_lh_subplanning_error_set,
      agentos::round92::agentos_lh_subplanning_error_manage,
      agentos::round93::agentos_oc_observation_masking_get,
      agentos::round93::agentos_oc_observation_masking_set,
      agentos::round93::agentos_oc_observation_masking_manage,
      agentos::round93::agentos_oc_batched_masking_get,
      agentos::round93::agentos_oc_batched_masking_set,
      agentos::round93::agentos_oc_batched_masking_manage,
      agentos::round93::agentos_oc_masking_window_get,
      agentos::round93::agentos_oc_masking_window_set,
      agentos::round93::agentos_oc_masking_window_manage,
      agentos::round93::agentos_oc_trajectory_elongation_get,
      agentos::round93::agentos_oc_trajectory_elongation_set,
      agentos::round93::agentos_oc_trajectory_elongation_manage,
      agentos::round93::agentos_oc_action_preserving_get,
      agentos::round93::agentos_oc_action_preserving_set,
      agentos::round93::agentos_oc_action_preserving_manage,
      agentos::round93::agentos_oc_missing_history_get,
      agentos::round93::agentos_oc_missing_history_set,
      agentos::round93::agentos_oc_missing_history_manage,
      agentos::round93::agentos_oc_observation_share_get,
      agentos::round93::agentos_oc_observation_share_set,
      agentos::round93::agentos_oc_observation_share_manage,
      agentos::round93::agentos_oc_hybrid_compaction_get,
      agentos::round93::agentos_oc_hybrid_compaction_set,
      agentos::round93::agentos_oc_hybrid_compaction_manage,
      agentos::round93::agentos_oc_failure_signal_keep_get,
      agentos::round93::agentos_oc_failure_signal_keep_set,
      agentos::round93::agentos_oc_failure_signal_keep_manage,
      agentos::round93::agentos_oc_cache_hostile_summary_get,
      agentos::round93::agentos_oc_cache_hostile_summary_set,
      agentos::round93::agentos_oc_cache_hostile_summary_manage,
      agentos::round94::agentos_cs_consensus_validity_get,
      agentos::round94::agentos_cs_consensus_validity_set,
      agentos::round94::agentos_cs_consensus_validity_manage,
      agentos::round94::agentos_cs_consensus_liveness_get,
      agentos::round94::agentos_cs_consensus_liveness_set,
      agentos::round94::agentos_cs_consensus_liveness_manage,
      agentos::round94::agentos_cs_byzantine_tolerance_get,
      agentos::round94::agentos_cs_byzantine_tolerance_set,
      agentos::round94::agentos_cs_byzantine_tolerance_manage,
      agentos::round94::agentos_cs_group_size_limit_get,
      agentos::round94::agentos_cs_group_size_limit_set,
      agentos::round94::agentos_cs_group_size_limit_manage,
      agentos::round94::agentos_cs_adversary_prompt_get,
      agentos::round94::agentos_cs_adversary_prompt_set,
      agentos::round94::agentos_cs_adversary_prompt_manage,
      agentos::round94::agentos_cs_termination_vote_get,
      agentos::round94::agentos_cs_termination_vote_set,
      agentos::round94::agentos_cs_termination_vote_manage,
      agentos::round94::agentos_cs_equivocation_guard_get,
      agentos::round94::agentos_cs_equivocation_guard_set,
      agentos::round94::agentos_cs_equivocation_guard_manage,
      agentos::round94::agentos_cs_debate_cost_get,
      agentos::round94::agentos_cs_debate_cost_set,
      agentos::round94::agentos_cs_debate_cost_manage,
      agentos::round94::agentos_cs_constraint_restatement_get,
      agentos::round94::agentos_cs_constraint_restatement_set,
      agentos::round94::agentos_cs_constraint_restatement_manage,
      agentos::round94::agentos_cs_consensus_fallback_get,
      agentos::round94::agentos_cs_consensus_fallback_set,
      agentos::round94::agentos_cs_consensus_fallback_manage,
      agentos::round95::agentos_ca_group_relative_credit_get,
      agentos::round95::agentos_ca_group_relative_credit_set,
      agentos::round95::agentos_ca_group_relative_credit_manage,
      agentos::round95::agentos_ca_presence_credit_guard_get,
      agentos::round95::agentos_ca_presence_credit_guard_set,
      agentos::round95::agentos_ca_presence_credit_guard_manage,
      agentos::round95::agentos_ca_first_error_localization_get,
      agentos::round95::agentos_ca_first_error_localization_set,
      agentos::round95::agentos_ca_first_error_localization_manage,
      agentos::round95::agentos_ca_shapley_credit_get,
      agentos::round95::agentos_ca_shapley_credit_set,
      agentos::round95::agentos_ca_shapley_credit_manage,
      agentos::round95::agentos_ca_credit_conservation_get,
      agentos::round95::agentos_ca_credit_conservation_set,
      agentos::round95::agentos_ca_credit_conservation_manage,
      agentos::round95::agentos_ca_signed_message_credit_get,
      agentos::round95::agentos_ca_signed_message_credit_set,
      agentos::round95::agentos_ca_signed_message_credit_manage,
      agentos::round95::agentos_ca_repair_aware_preference_get,
      agentos::round95::agentos_ca_repair_aware_preference_set,
      agentos::round95::agentos_ca_repair_aware_preference_manage,
      agentos::round95::agentos_ca_handoff_use_audit_get,
      agentos::round95::agentos_ca_handoff_use_audit_set,
      agentos::round95::agentos_ca_handoff_use_audit_manage,
      agentos::round95::agentos_ca_error_intro_propagate_get,
      agentos::round95::agentos_ca_error_intro_propagate_set,
      agentos::round95::agentos_ca_error_intro_propagate_manage,
      agentos::round95::agentos_ca_skill_change_target_get,
      agentos::round95::agentos_ca_skill_change_target_set,
      agentos::round95::agentos_ca_skill_change_target_manage,
      agentos::round96::agentos_sd_differential_distillation_get,
      agentos::round96::agentos_sd_differential_distillation_set,
      agentos::round96::agentos_sd_differential_distillation_manage,
      agentos::round96::agentos_sd_failure_lesson_get,
      agentos::round96::agentos_sd_failure_lesson_set,
      agentos::round96::agentos_sd_failure_lesson_manage,
      agentos::round96::agentos_sd_hierarchical_skillbank_get,
      agentos::round96::agentos_sd_hierarchical_skillbank_set,
      agentos::round96::agentos_sd_hierarchical_skillbank_manage,
      agentos::round96::agentos_sd_experience_labeling_get,
      agentos::round96::agentos_sd_experience_labeling_set,
      agentos::round96::agentos_sd_experience_labeling_manage,
      agentos::round96::agentos_sd_procedural_anchoring_get,
      agentos::round96::agentos_sd_procedural_anchoring_set,
      agentos::round96::agentos_sd_procedural_anchoring_manage,
      agentos::round96::agentos_sd_skill_format_standard_get,
      agentos::round96::agentos_sd_skill_format_standard_set,
      agentos::round96::agentos_sd_skill_format_standard_manage,
      agentos::round96::agentos_sd_retrieval_precision_scale_get,
      agentos::round96::agentos_sd_retrieval_precision_scale_set,
      agentos::round96::agentos_sd_retrieval_precision_scale_manage,
      agentos::round96::agentos_sd_boundary_fault_tradeoff_get,
      agentos::round96::agentos_sd_boundary_fault_tradeoff_set,
      agentos::round96::agentos_sd_boundary_fault_tradeoff_manage,
      agentos::round96::agentos_sd_recursive_evolution_get,
      agentos::round96::agentos_sd_recursive_evolution_set,
      agentos::round96::agentos_sd_recursive_evolution_manage,
      agentos::round96::agentos_sd_teacher_dependency_get,
      agentos::round96::agentos_sd_teacher_dependency_set,
      agentos::round96::agentos_sd_teacher_dependency_manage,
      agentos::round97::agentos_lt_ttft_budget_get,
      agentos::round97::agentos_lt_ttft_budget_set,
      agentos::round97::agentos_lt_ttft_budget_manage,
      agentos::round97::agentos_lt_streaming_confidence_gate_get,
      agentos::round97::agentos_lt_streaming_confidence_gate_set,
      agentos::round97::agentos_lt_streaming_confidence_gate_manage,
      agentos::round97::agentos_lt_streaming_race_guard_get,
      agentos::round97::agentos_lt_streaming_race_guard_set,
      agentos::round97::agentos_lt_streaming_race_guard_manage,
      agentos::round97::agentos_lt_speculative_tool_call_get,
      agentos::round97::agentos_lt_speculative_tool_call_set,
      agentos::round97::agentos_lt_speculative_tool_call_manage,
      agentos::round97::agentos_lt_unsafe_write_buffer_get,
      agentos::round97::agentos_lt_unsafe_write_buffer_set,
      agentos::round97::agentos_lt_unsafe_write_buffer_manage,
      agentos::round97::agentos_lt_async_io_overlap_get,
      agentos::round97::agentos_lt_async_io_overlap_set,
      agentos::round97::agentos_lt_async_io_overlap_manage,
      agentos::round97::agentos_lt_speculation_cancellation_get,
      agentos::round97::agentos_lt_speculation_cancellation_set,
      agentos::round97::agentos_lt_speculation_cancellation_manage,
      agentos::round97::agentos_lt_parallel_tool_latency_get,
      agentos::round97::agentos_lt_parallel_tool_latency_set,
      agentos::round97::agentos_lt_parallel_tool_latency_manage,
      agentos::round97::agentos_lt_status_streaming_get,
      agentos::round97::agentos_lt_status_streaming_set,
      agentos::round97::agentos_lt_status_streaming_manage,
      agentos::round97::agentos_lt_partial_correction_get,
      agentos::round97::agentos_lt_partial_correction_set,
      agentos::round97::agentos_lt_partial_correction_manage,
      agentos::round98::agentos_fr_failure_repeat_guard_get,
      agentos::round98::agentos_fr_failure_repeat_guard_set,
      agentos::round98::agentos_fr_failure_repeat_guard_manage,
      agentos::round98::agentos_fr_outage_retry_get,
      agentos::round98::agentos_fr_outage_retry_set,
      agentos::round98::agentos_fr_outage_retry_manage,
      agentos::round98::agentos_fr_error_detail_feedback_get,
      agentos::round98::agentos_fr_error_detail_feedback_set,
      agentos::round98::agentos_fr_error_detail_feedback_manage,
      agentos::round98::agentos_fr_verifier_verdict_terse_get,
      agentos::round98::agentos_fr_verifier_verdict_terse_set,
      agentos::round98::agentos_fr_verifier_verdict_terse_manage,
      agentos::round98::agentos_fr_failed_call_redaction_get,
      agentos::round98::agentos_fr_failed_call_redaction_set,
      agentos::round98::agentos_fr_failed_call_redaction_manage,
      agentos::round98::agentos_fr_loop_breaker_get,
      agentos::round98::agentos_fr_loop_breaker_set,
      agentos::round98::agentos_fr_loop_breaker_manage,
      agentos::round98::agentos_fr_partial_batch_halt_get,
      agentos::round98::agentos_fr_partial_batch_halt_set,
      agentos::round98::agentos_fr_partial_batch_halt_manage,
      agentos::round98::agentos_fr_structured_reflection_get,
      agentos::round98::agentos_fr_structured_reflection_set,
      agentos::round98::agentos_fr_structured_reflection_manage,
      agentos::round98::agentos_fr_self_recovery_wait_get,
      agentos::round98::agentos_fr_self_recovery_wait_set,
      agentos::round98::agentos_fr_self_recovery_wait_manage,
      agentos::round98::agentos_fr_intervention_prediction_get,
      agentos::round98::agentos_fr_intervention_prediction_set,
      agentos::round98::agentos_fr_intervention_prediction_manage,
      agentos::round99::agentos_cf_commons_guard_get,
      agentos::round99::agentos_cf_commons_guard_set,
      agentos::round99::agentos_cf_commons_guard_manage,
      agentos::round99::agentos_cf_rule_proliferation_decay_get,
      agentos::round99::agentos_cf_rule_proliferation_decay_set,
      agentos::round99::agentos_cf_rule_proliferation_decay_manage,
      agentos::round99::agentos_cf_information_cascade_guard_get,
      agentos::round99::agentos_cf_information_cascade_guard_set,
      agentos::round99::agentos_cf_information_cascade_guard_manage,
      agentos::round99::agentos_cf_ownership_assignment_get,
      agentos::round99::agentos_cf_ownership_assignment_set,
      agentos::round99::agentos_cf_ownership_assignment_manage,
      agentos::round99::agentos_cf_governance_overhead_get,
      agentos::round99::agentos_cf_governance_overhead_set,
      agentos::round99::agentos_cf_governance_overhead_manage,
      agentos::round99::agentos_cf_intent_entropy_retention_get,
      agentos::round99::agentos_cf_intent_entropy_retention_set,
      agentos::round99::agentos_cf_intent_entropy_retention_manage,
      agentos::round99::agentos_cf_convention_stability_get,
      agentos::round99::agentos_cf_convention_stability_set,
      agentos::round99::agentos_cf_convention_stability_manage,
      agentos::round99::agentos_cf_emergent_collusion_guard_get,
      agentos::round99::agentos_cf_emergent_collusion_guard_set,
      agentos::round99::agentos_cf_emergent_collusion_guard_manage,
      agentos::round99::agentos_cf_nonstationarity_tracking_get,
      agentos::round99::agentos_cf_nonstationarity_tracking_set,
      agentos::round99::agentos_cf_nonstationarity_tracking_manage,
      agentos::round99::agentos_cf_free_riding_guard_get,
      agentos::round99::agentos_cf_free_riding_guard_set,
      agentos::round99::agentos_cf_free_riding_guard_manage,
      agentos::round100::agentos_er_pass_caret_k_get,
      agentos::round100::agentos_er_pass_caret_k_set,
      agentos::round100::agentos_er_pass_caret_k_manage,
      agentos::round100::agentos_er_multi_run_estimate_get,
      agentos::round100::agentos_er_multi_run_estimate_set,
      agentos::round100::agentos_er_multi_run_estimate_manage,
      agentos::round100::agentos_er_power_analysis_get,
      agentos::round100::agentos_er_power_analysis_set,
      agentos::round100::agentos_er_power_analysis_manage,
      agentos::round100::agentos_er_tool_sequence_consistency_get,
      agentos::round100::agentos_er_tool_sequence_consistency_set,
      agentos::round100::agentos_er_tool_sequence_consistency_manage,
      agentos::round100::agentos_er_argument_consistency_get,
      agentos::round100::agentos_er_argument_consistency_set,
      agentos::round100::agentos_er_argument_consistency_manage,
      agentos::round100::agentos_er_early_divergence_tracking_get,
      agentos::round100::agentos_er_early_divergence_tracking_set,
      agentos::round100::agentos_er_early_divergence_tracking_manage,
      agentos::round100::agentos_er_temperature_zero_variance_get,
      agentos::round100::agentos_er_temperature_zero_variance_set,
      agentos::round100::agentos_er_temperature_zero_variance_manage,
      agentos::round100::agentos_er_benchmark_task_audit_get,
      agentos::round100::agentos_er_benchmark_task_audit_set,
      agentos::round100::agentos_er_benchmark_task_audit_manage,
      agentos::round100::agentos_er_variance_decomposition_get,
      agentos::round100::agentos_er_variance_decomposition_set,
      agentos::round100::agentos_er_variance_decomposition_manage,
      agentos::round100::agentos_er_adjacent_rank_distinguish_get,
      agentos::round100::agentos_er_adjacent_rank_distinguish_set,
      agentos::round100::agentos_er_adjacent_rank_distinguish_manage,
      agentos::round101::agentos_sv_specification_clarity_get,
      agentos::round101::agentos_sv_specification_clarity_set,
      agentos::round101::agentos_sv_specification_clarity_manage,
      agentos::round101::agentos_sv_role_boundary_get,
      agentos::round101::agentos_sv_role_boundary_set,
      agentos::round101::agentos_sv_role_boundary_manage,
      agentos::round101::agentos_sv_done_definition_check_get,
      agentos::round101::agentos_sv_done_definition_check_set,
      agentos::round101::agentos_sv_done_definition_check_manage,
      agentos::round101::agentos_sv_reasoning_action_match_get,
      agentos::round101::agentos_sv_reasoning_action_match_set,
      agentos::round101::agentos_sv_reasoning_action_match_manage,
      agentos::round101::agentos_sv_clarification_request_get,
      agentos::round101::agentos_sv_clarification_request_set,
      agentos::round101::agentos_sv_clarification_request_manage,
      agentos::round101::agentos_sv_minority_signal_retention_get,
      agentos::round101::agentos_sv_minority_signal_retention_set,
      agentos::round101::agentos_sv_minority_signal_retention_manage,
      agentos::round101::agentos_sv_error_recovery_closure_get,
      agentos::round101::agentos_sv_error_recovery_closure_set,
      agentos::round101::agentos_sv_error_recovery_closure_manage,
      agentos::round101::agentos_sv_shared_state_sync_get,
      agentos::round101::agentos_sv_shared_state_sync_set,
      agentos::round101::agentos_sv_shared_state_sync_manage,
      agentos::round101::agentos_sv_critical_message_ack_get,
      agentos::round101::agentos_sv_critical_message_ack_set,
      agentos::round101::agentos_sv_critical_message_ack_manage,
      agentos::round101::agentos_sv_independent_verification_get,
      agentos::round101::agentos_sv_independent_verification_set,
      agentos::round101::agentos_sv_independent_verification_manage,
      agentos::round102::agentos_od_input_drift_watch_get,
      agentos::round102::agentos_od_input_drift_watch_set,
      agentos::round102::agentos_od_input_drift_watch_manage,
      agentos::round102::agentos_od_model_canary_run_get,
      agentos::round102::agentos_od_model_canary_run_set,
      agentos::round102::agentos_od_model_canary_run_manage,
      agentos::round102::agentos_od_retrieval_drift_watch_get,
      agentos::round102::agentos_od_retrieval_drift_watch_set,
      agentos::round102::agentos_od_retrieval_drift_watch_manage,
      agentos::round102::agentos_od_prompt_version_trace_get,
      agentos::round102::agentos_od_prompt_version_trace_set,
      agentos::round102::agentos_od_prompt_version_trace_manage,
      agentos::round102::agentos_od_trace_replay_ready_get,
      agentos::round102::agentos_od_trace_replay_ready_set,
      agentos::round102::agentos_od_trace_replay_ready_manage,
      agentos::round102::agentos_od_acceptance_rate_track_get,
      agentos::round102::agentos_od_acceptance_rate_track_set,
      agentos::round102::agentos_od_acceptance_rate_track_manage,
      agentos::round102::agentos_od_guardrail_trigger_rate_get,
      agentos::round102::agentos_od_guardrail_trigger_rate_set,
      agentos::round102::agentos_od_guardrail_trigger_rate_manage,
      agentos::round102::agentos_od_cost_per_task_track_get,
      agentos::round102::agentos_od_cost_per_task_track_set,
      agentos::round102::agentos_od_cost_per_task_track_manage,
      agentos::round102::agentos_od_shadow_assist_rollout_get,
      agentos::round102::agentos_od_shadow_assist_rollout_set,
      agentos::round102::agentos_od_shadow_assist_rollout_manage,
      agentos::round102::agentos_od_feedback_to_eval_case_get,
      agentos::round102::agentos_od_feedback_to_eval_case_set,
      agentos::round102::agentos_od_feedback_to_eval_case_manage,
      agentos::round103::agentos_mu_retrieval_quality_gate_get,
      agentos::round103::agentos_mu_retrieval_quality_gate_set,
      agentos::round103::agentos_mu_retrieval_quality_gate_manage,
      agentos::round103::agentos_mu_memory_utilization_check_get,
      agentos::round103::agentos_mu_memory_utilization_check_set,
      agentos::round103::agentos_mu_memory_utilization_check_manage,
      agentos::round103::agentos_mu_raw_chunk_retention_get,
      agentos::round103::agentos_mu_raw_chunk_retention_set,
      agentos::round103::agentos_mu_raw_chunk_retention_manage,
      agentos::round103::agentos_mu_hybrid_rerank_use_get,
      agentos::round103::agentos_mu_hybrid_rerank_use_set,
      agentos::round103::agentos_mu_hybrid_rerank_use_manage,
      agentos::round103::agentos_mu_stale_fact_overwrite_get,
      agentos::round103::agentos_mu_stale_fact_overwrite_set,
      agentos::round103::agentos_mu_stale_fact_overwrite_manage,
      agentos::round103::agentos_mu_coexisting_fact_keep_get,
      agentos::round103::agentos_mu_coexisting_fact_keep_set,
      agentos::round103::agentos_mu_coexisting_fact_keep_manage,
      agentos::round103::agentos_mu_conditional_fact_retention_get,
      agentos::round103::agentos_mu_conditional_fact_retention_set,
      agentos::round103::agentos_mu_conditional_fact_retention_manage,
      agentos::round103::agentos_mu_long_hop_retrieval_get,
      agentos::round103::agentos_mu_long_hop_retrieval_set,
      agentos::round103::agentos_mu_long_hop_retrieval_manage,
      agentos::round103::agentos_mu_memory_provenance_expose_get,
      agentos::round103::agentos_mu_memory_provenance_expose_set,
      agentos::round103::agentos_mu_memory_provenance_expose_manage,
      agentos::round103::agentos_mu_derived_state_expose_get,
      agentos::round103::agentos_mu_derived_state_expose_set,
      agentos::round103::agentos_mu_derived_state_expose_manage,
      agentos::round104::agentos_ac_goal_shaped_tool_get,
      agentos::round104::agentos_ac_goal_shaped_tool_set,
      agentos::round104::agentos_ac_goal_shaped_tool_manage,
      agentos::round104::agentos_ac_when_to_use_desc_get,
      agentos::round104::agentos_ac_when_to_use_desc_set,
      agentos::round104::agentos_ac_when_to_use_desc_manage,
      agentos::round104::agentos_ac_param_constraint_desc_get,
      agentos::round104::agentos_ac_param_constraint_desc_set,
      agentos::round104::agentos_ac_param_constraint_desc_manage,
      agentos::round104::agentos_ac_call_example_embed_get,
      agentos::round104::agentos_ac_call_example_embed_set,
      agentos::round104::agentos_ac_call_example_embed_manage,
      agentos::round104::agentos_ac_poka_yoke_input_get,
      agentos::round104::agentos_ac_poka_yoke_input_set,
      agentos::round104::agentos_ac_poka_yoke_input_manage,
      agentos::round104::agentos_ac_tool_namespacing_get,
      agentos::round104::agentos_ac_tool_namespacing_set,
      agentos::round104::agentos_ac_tool_namespacing_manage,
      agentos::round104::agentos_ac_meaningful_context_return_get,
      agentos::round104::agentos_ac_meaningful_context_return_set,
      agentos::round104::agentos_ac_meaningful_context_return_manage,
      agentos::round104::agentos_ac_token_efficient_response_get,
      agentos::round104::agentos_ac_token_efficient_response_set,
      agentos::round104::agentos_ac_token_efficient_response_manage,
      agentos::round104::agentos_ac_tool_search_discovery_get,
      agentos::round104::agentos_ac_tool_search_discovery_set,
      agentos::round104::agentos_ac_tool_search_discovery_manage,
      agentos::round104::agentos_ac_read_write_tool_split_get,
      agentos::round104::agentos_ac_read_write_tool_split_set,
      agentos::round104::agentos_ac_read_write_tool_split_manage,
      agentos::round105::agentos_pv_prompt_boundary_minimize_get,
      agentos::round105::agentos_pv_prompt_boundary_minimize_set,
      agentos::round105::agentos_pv_prompt_boundary_minimize_manage,
      agentos::round105::agentos_pv_identifier_tokenization_get,
      agentos::round105::agentos_pv_identifier_tokenization_set,
      agentos::round105::agentos_pv_identifier_tokenization_manage,
      agentos::round105::agentos_pv_output_rehydration_get,
      agentos::round105::agentos_pv_output_rehydration_set,
      agentos::round105::agentos_pv_output_rehydration_manage,
      agentos::round105::agentos_pv_pre_index_sanitize_get,
      agentos::round105::agentos_pv_pre_index_sanitize_set,
      agentos::round105::agentos_pv_pre_index_sanitize_manage,
      agentos::round105::agentos_pv_classification_tier_propagate_get,
      agentos::round105::agentos_pv_classification_tier_propagate_set,
      agentos::round105::agentos_pv_classification_tier_propagate_manage,
      agentos::round105::agentos_pv_cache_key_isolation_get,
      agentos::round105::agentos_pv_cache_key_isolation_set,
      agentos::round105::agentos_pv_cache_key_isolation_manage,
      agentos::round105::agentos_pv_dp_aggregate_only_get,
      agentos::round105::agentos_pv_dp_aggregate_only_set,
      agentos::round105::agentos_pv_dp_aggregate_only_manage,
      agentos::round105::agentos_pv_tee_attestation_check_get,
      agentos::round105::agentos_pv_tee_attestation_check_set,
      agentos::round105::agentos_pv_tee_attestation_check_manage,
      agentos::round105::agentos_pv_identifier_vault_separation_get,
      agentos::round105::agentos_pv_identifier_vault_separation_set,
      agentos::round105::agentos_pv_identifier_vault_separation_manage,
      agentos::round105::agentos_pv_derived_artifact_purge_get,
      agentos::round105::agentos_pv_derived_artifact_purge_set,
      agentos::round105::agentos_pv_derived_artifact_purge_manage,
      agentos::round106::agentos_sw_stigmergic_coordination_get,
      agentos::round106::agentos_sw_stigmergic_coordination_set,
      agentos::round106::agentos_sw_stigmergic_coordination_manage,
      agentos::round106::agentos_sw_pheromone_decay_get,
      agentos::round106::agentos_sw_pheromone_decay_set,
      agentos::round106::agentos_sw_pheromone_decay_manage,
      agentos::round106::agentos_sw_quorum_sensing_threshold_get,
      agentos::round106::agentos_sw_quorum_sensing_threshold_set,
      agentos::round106::agentos_sw_quorum_sensing_threshold_manage,
      agentos::round106::agentos_sw_work_stealing_claim_get,
      agentos::round106::agentos_sw_work_stealing_claim_set,
      agentos::round106::agentos_sw_work_stealing_claim_manage,
      agentos::round106::agentos_sw_threshold_task_allocation_get,
      agentos::round106::agentos_sw_threshold_task_allocation_set,
      agentos::round106::agentos_sw_threshold_task_allocation_manage,
      agentos::round106::agentos_sw_emergence_monitoring_get,
      agentos::round106::agentos_sw_emergence_monitoring_set,
      agentos::round106::agentos_sw_emergence_monitoring_manage,
      agentos::round106::agentos_sw_emergent_deadlock_detect_get,
      agentos::round106::agentos_sw_emergent_deadlock_detect_set,
      agentos::round106::agentos_sw_emergent_deadlock_detect_manage,
      agentos::round106::agentos_sw_layered_swarm_roles_get,
      agentos::round106::agentos_sw_layered_swarm_roles_set,
      agentos::round106::agentos_sw_layered_swarm_roles_manage,
      agentos::round106::agentos_sw_hybrid_coordination_mix_get,
      agentos::round106::agentos_sw_hybrid_coordination_mix_set,
      agentos::round106::agentos_sw_hybrid_coordination_mix_manage,
      agentos::round106::agentos_sw_population_lifecycle_get,
      agentos::round106::agentos_sw_population_lifecycle_set,
      agentos::round106::agentos_sw_population_lifecycle_manage,
      agentos::round107::agentos_dq_boundary_validation_get,
      agentos::round107::agentos_dq_boundary_validation_set,
      agentos::round107::agentos_dq_boundary_validation_manage,
      agentos::round107::agentos_dq_entity_resolution_get,
      agentos::round107::agentos_dq_entity_resolution_set,
      agentos::round107::agentos_dq_entity_resolution_manage,
      agentos::round107::agentos_dq_sentinel_value_detect_get,
      agentos::round107::agentos_dq_sentinel_value_detect_set,
      agentos::round107::agentos_dq_sentinel_value_detect_manage,
      agentos::round107::agentos_dq_timezone_normalization_get,
      agentos::round107::agentos_dq_timezone_normalization_set,
      agentos::round107::agentos_dq_timezone_normalization_manage,
      agentos::round107::agentos_dq_freshness_threshold_get,
      agentos::round107::agentos_dq_freshness_threshold_set,
      agentos::round107::agentos_dq_freshness_threshold_manage,
      agentos::round107::agentos_dq_completeness_check_get,
      agentos::round107::agentos_dq_completeness_check_set,
      agentos::round107::agentos_dq_completeness_check_manage,
      agentos::round107::agentos_dq_semantic_consistency_get,
      agentos::round107::agentos_dq_semantic_consistency_set,
      agentos::round107::agentos_dq_semantic_consistency_manage,
      agentos::round107::agentos_dq_quarantine_batch_get,
      agentos::round107::agentos_dq_quarantine_batch_set,
      agentos::round107::agentos_dq_quarantine_batch_manage,
      agentos::round107::agentos_dq_business_invariant_check_get,
      agentos::round107::agentos_dq_business_invariant_check_set,
      agentos::round107::agentos_dq_business_invariant_check_manage,
      agentos::round107::agentos_dq_identity_fragmentation_get,
      agentos::round107::agentos_dq_identity_fragmentation_set,
      agentos::round107::agentos_dq_identity_fragmentation_manage,
      agentos::round108::agentos_mg_schema_identity_declare_get,
      agentos::round108::agentos_mg_schema_identity_declare_set,
      agentos::round108::agentos_mg_schema_identity_declare_manage,
      agentos::round108::agentos_mg_upcast_chain_migration_get,
      agentos::round108::agentos_mg_upcast_chain_migration_set,
      agentos::round108::agentos_mg_upcast_chain_migration_manage,
      agentos::round108::agentos_mg_reader_first_rollout_get,
      agentos::round108::agentos_mg_reader_first_rollout_set,
      agentos::round108::agentos_mg_reader_first_rollout_manage,
      agentos::round108::agentos_mg_transitive_compatibility_get,
      agentos::round108::agentos_mg_transitive_compatibility_set,
      agentos::round108::agentos_mg_transitive_compatibility_manage,
      agentos::round108::agentos_mg_user_config_preservation_get,
      agentos::round108::agentos_mg_user_config_preservation_set,
      agentos::round108::agentos_mg_user_config_preservation_manage,
      agentos::round108::agentos_mg_migration_receipt_get,
      agentos::round108::agentos_mg_migration_receipt_set,
      agentos::round108::agentos_mg_migration_receipt_manage,
      agentos::round108::agentos_mg_breaking_change_classify_get,
      agentos::round108::agentos_mg_breaking_change_classify_set,
      agentos::round108::agentos_mg_breaking_change_classify_manage,
      agentos::round108::agentos_mg_compatibility_matrix_get,
      agentos::round108::agentos_mg_compatibility_matrix_set,
      agentos::round108::agentos_mg_compatibility_matrix_manage,
      agentos::round108::agentos_mg_deprecation_window_get,
      agentos::round108::agentos_mg_deprecation_window_set,
      agentos::round108::agentos_mg_deprecation_window_manage,
      agentos::round108::agentos_mg_migration_rollback_get,
      agentos::round108::agentos_mg_migration_rollback_set,
      agentos::round108::agentos_mg_migration_rollback_manage,
      agentos::round109::agentos_ht_over_reliance_detect_get,
      agentos::round109::agentos_ht_over_reliance_detect_set,
      agentos::round109::agentos_ht_over_reliance_detect_manage,
      agentos::round109::agentos_ht_under_reliance_detect_get,
      agentos::round109::agentos_ht_under_reliance_detect_set,
      agentos::round109::agentos_ht_under_reliance_detect_manage,
      agentos::round109::agentos_ht_delegation_adoption_split_get,
      agentos::round109::agentos_ht_delegation_adoption_split_set,
      agentos::round109::agentos_ht_delegation_adoption_split_manage,
      agentos::round109::agentos_ht_confidence_calibration_get,
      agentos::round109::agentos_ht_confidence_calibration_set,
      agentos::round109::agentos_ht_confidence_calibration_manage,
      agentos::round109::agentos_ht_confirmation_bias_guard_get,
      agentos::round109::agentos_ht_confirmation_bias_guard_set,
      agentos::round109::agentos_ht_confirmation_bias_guard_manage,
      agentos::round109::agentos_ht_evidence_grounded_explain_get,
      agentos::round109::agentos_ht_evidence_grounded_explain_set,
      agentos::round109::agentos_ht_evidence_grounded_explain_manage,
      agentos::round109::agentos_ht_algorithm_aversion_watch_get,
      agentos::round109::agentos_ht_algorithm_aversion_watch_set,
      agentos::round109::agentos_ht_algorithm_aversion_watch_manage,
      agentos::round109::agentos_ht_disagreement_signal_get,
      agentos::round109::agentos_ht_disagreement_signal_set,
      agentos::round109::agentos_ht_disagreement_signal_manage,
      agentos::round109::agentos_ht_reliance_feedback_loop_get,
      agentos::round109::agentos_ht_reliance_feedback_loop_set,
      agentos::round109::agentos_ht_reliance_feedback_loop_manage,
      agentos::round109::agentos_ht_team_baseline_compare_get,
      agentos::round109::agentos_ht_team_baseline_compare_set,
      agentos::round109::agentos_ht_team_baseline_compare_manage,
      agentos::round110::agentos_pi_privilege_separation_get,
      agentos::round110::agentos_pi_privilege_separation_set,
      agentos::round110::agentos_pi_privilege_separation_manage,
      agentos::round110::agentos_pi_task_alignment_check_get,
      agentos::round110::agentos_pi_task_alignment_check_set,
      agentos::round110::agentos_pi_task_alignment_check_manage,
      agentos::round110::agentos_pi_out_of_band_enforcement_get,
      agentos::round110::agentos_pi_out_of_band_enforcement_set,
      agentos::round110::agentos_pi_out_of_band_enforcement_manage,
      agentos::round110::agentos_pi_adaptive_attack_evaluation_get,
      agentos::round110::agentos_pi_adaptive_attack_evaluation_set,
      agentos::round110::agentos_pi_adaptive_attack_evaluation_manage,
      agentos::round110::agentos_pi_structured_input_wrapping_get,
      agentos::round110::agentos_pi_structured_input_wrapping_set,
      agentos::round110::agentos_pi_structured_input_wrapping_manage,
      agentos::round110::agentos_pi_tool_output_validation_get,
      agentos::round110::agentos_pi_tool_output_validation_set,
      agentos::round110::agentos_pi_tool_output_validation_manage,
      agentos::round110::agentos_pi_capability_sandboxing_get,
      agentos::round110::agentos_pi_capability_sandboxing_set,
      agentos::round110::agentos_pi_capability_sandboxing_manage,
      agentos::round110::agentos_pi_continuous_red_teaming_get,
      agentos::round110::agentos_pi_continuous_red_teaming_set,
      agentos::round110::agentos_pi_continuous_red_teaming_manage,
      agentos::round110::agentos_pi_utility_under_attack_get,
      agentos::round110::agentos_pi_utility_under_attack_set,
      agentos::round110::agentos_pi_utility_under_attack_manage,
      agentos::round110::agentos_pi_provenance_binding_get,
      agentos::round110::agentos_pi_provenance_binding_set,
      agentos::round110::agentos_pi_provenance_binding_manage,
      agentos::round111::agentos_ma_failure_injection_harness_get,
      agentos::round111::agentos_ma_failure_injection_harness_set,
      agentos::round111::agentos_ma_failure_injection_harness_manage,
      agentos::round111::agentos_ma_cascade_radius_metric_get,
      agentos::round111::agentos_ma_cascade_radius_metric_set,
      agentos::round111::agentos_ma_cascade_radius_metric_manage,
      agentos::round111::agentos_ma_recovery_tier_classify_get,
      agentos::round111::agentos_ma_recovery_tier_classify_set,
      agentos::round111::agentos_ma_recovery_tier_classify_manage,
      agentos::round111::agentos_ma_failure_attribution_get,
      agentos::round111::agentos_ma_failure_attribution_set,
      agentos::round111::agentos_ma_failure_attribution_manage,
      agentos::round111::agentos_ma_full_trace_retention_get,
      agentos::round111::agentos_ma_full_trace_retention_set,
      agentos::round111::agentos_ma_full_trace_retention_manage,
      agentos::round111::agentos_ma_architecture_task_alignment_get,
      agentos::round111::agentos_ma_architecture_task_alignment_set,
      agentos::round111::agentos_ma_architecture_task_alignment_manage,
      agentos::round111::agentos_ma_minority_suppression_watch_get,
      agentos::round111::agentos_ma_minority_suppression_watch_set,
      agentos::round111::agentos_ma_minority_suppression_watch_manage,
      agentos::round111::agentos_ma_error_amplification_watch_get,
      agentos::round111::agentos_ma_error_amplification_watch_set,
      agentos::round111::agentos_ma_error_amplification_watch_manage,
      agentos::round111::agentos_ma_hub_infection_guard_get,
      agentos::round111::agentos_ma_hub_infection_guard_set,
      agentos::round111::agentos_ma_hub_infection_guard_manage,
      agentos::round111::agentos_ma_inspector_challenger_get,
      agentos::round111::agentos_ma_inspector_challenger_set,
      agentos::round111::agentos_ma_inspector_challenger_manage,
      agentos::round112::agentos_ce_cost_per_outcome_get,
      agentos::round112::agentos_ce_cost_per_outcome_set,
      agentos::round112::agentos_ce_cost_per_outcome_manage,
      agentos::round112::agentos_ce_loop_cost_quadratic_get,
      agentos::round112::agentos_ce_loop_cost_quadratic_set,
      agentos::round112::agentos_ce_loop_cost_quadratic_manage,
      agentos::round112::agentos_ce_cache_prefix_layout_get,
      agentos::round112::agentos_ce_cache_prefix_layout_set,
      agentos::round112::agentos_ce_cache_prefix_layout_manage,
      agentos::round112::agentos_ce_cache_breakeven_check_get,
      agentos::round112::agentos_ce_cache_breakeven_check_set,
      agentos::round112::agentos_ce_cache_breakeven_check_manage,
      agentos::round112::agentos_ce_difficulty_routing_get,
      agentos::round112::agentos_ce_difficulty_routing_set,
      agentos::round112::agentos_ce_difficulty_routing_manage,
      agentos::round112::agentos_ce_budget_ledger_ceiling_get,
      agentos::round112::agentos_ce_budget_ledger_ceiling_set,
      agentos::round112::agentos_ce_budget_ledger_ceiling_manage,
      agentos::round112::agentos_ce_output_length_cap_get,
      agentos::round112::agentos_ce_output_length_cap_set,
      agentos::round112::agentos_ce_output_length_cap_manage,
      agentos::round112::agentos_ce_context_editing_get,
      agentos::round112::agentos_ce_context_editing_set,
      agentos::round112::agentos_ce_context_editing_manage,
      agentos::round112::agentos_ce_failure_escalation_once_get,
      agentos::round112::agentos_ce_failure_escalation_once_set,
      agentos::round112::agentos_ce_failure_escalation_once_manage,
      agentos::round112::agentos_ce_tool_surface_pruning_get,
      agentos::round112::agentos_ce_tool_surface_pruning_set,
      agentos::round112::agentos_ce_tool_surface_pruning_manage,
      agentos::round113::agentos_tp_topology_selection_get,
      agentos::round113::agentos_tp_topology_selection_set,
      agentos::round113::agentos_tp_topology_selection_manage,
      agentos::round113::agentos_tp_coordination_tax_get,
      agentos::round113::agentos_tp_coordination_tax_set,
      agentos::round113::agentos_tp_coordination_tax_manage,
      agentos::round113::agentos_tp_agent_count_plateau_get,
      agentos::round113::agentos_tp_agent_count_plateau_set,
      agentos::round113::agentos_tp_agent_count_plateau_manage,
      agentos::round113::agentos_tp_central_circuit_breaker_get,
      agentos::round113::agentos_tp_central_circuit_breaker_set,
      agentos::round113::agentos_tp_central_circuit_breaker_manage,
      agentos::round113::agentos_tp_simple_pattern_first_get,
      agentos::round113::agentos_tp_simple_pattern_first_set,
      agentos::round113::agentos_tp_simple_pattern_first_manage,
      agentos::round113::agentos_tp_fanout_fanin_merge_get,
      agentos::round113::agentos_tp_fanout_fanin_merge_set,
      agentos::round113::agentos_tp_fanout_fanin_merge_manage,
      agentos::round113::agentos_tp_supervisor_bottleneck_get,
      agentos::round113::agentos_tp_supervisor_bottleneck_set,
      agentos::round113::agentos_tp_supervisor_bottleneck_manage,
      agentos::round113::agentos_tp_evidence_only_board_get,
      agentos::round113::agentos_tp_evidence_only_board_set,
      agentos::round113::agentos_tp_evidence_only_board_manage,
      agentos::round113::agentos_tp_rule_lifecycle_pruning_get,
      agentos::round113::agentos_tp_rule_lifecycle_pruning_set,
      agentos::round113::agentos_tp_rule_lifecycle_pruning_manage,
      agentos::round113::agentos_tp_shared_resource_quota_get,
      agentos::round113::agentos_tp_shared_resource_quota_set,
      agentos::round113::agentos_tp_shared_resource_quota_manage,
      agentos::round114::agentos_jg_judge_validity_check_get,
      agentos::round114::agentos_jg_judge_validity_check_set,
      agentos::round114::agentos_jg_judge_validity_check_manage,
      agentos::round114::agentos_jg_kappa_gate_metric_get,
      agentos::round114::agentos_jg_kappa_gate_metric_set,
      agentos::round114::agentos_jg_kappa_gate_metric_manage,
      agentos::round114::agentos_jg_position_bias_audit_get,
      agentos::round114::agentos_jg_position_bias_audit_set,
      agentos::round114::agentos_jg_position_bias_audit_manage,
      agentos::round114::agentos_jg_self_preference_check_get,
      agentos::round114::agentos_jg_self_preference_check_set,
      agentos::round114::agentos_jg_self_preference_check_manage,
      agentos::round114::agentos_jg_scaffold_variance_split_get,
      agentos::round114::agentos_jg_scaffold_variance_split_set,
      agentos::round114::agentos_jg_scaffold_variance_split_manage,
      agentos::round114::agentos_jg_benchmark_task_audit_get,
      agentos::round114::agentos_jg_benchmark_task_audit_set,
      agentos::round114::agentos_jg_benchmark_task_audit_manage,
      agentos::round114::agentos_jg_private_holdout_set_get,
      agentos::round114::agentos_jg_private_holdout_set_set,
      agentos::round114::agentos_jg_private_holdout_set_manage,
      agentos::round114::agentos_jg_search_time_contamination_get,
      agentos::round114::agentos_jg_search_time_contamination_set,
      agentos::round114::agentos_jg_search_time_contamination_manage,
      agentos::round114::agentos_jg_ranking_stability_check_get,
      agentos::round114::agentos_jg_ranking_stability_check_set,
      agentos::round114::agentos_jg_ranking_stability_check_manage,
      agentos::round114::agentos_jg_gate_authority_review_get,
      agentos::round114::agentos_jg_gate_authority_review_set,
      agentos::round114::agentos_jg_gate_authority_review_manage,
      agentos::round115::agentos_sb_disposable_runtime_get,
      agentos::round115::agentos_sb_disposable_runtime_set,
      agentos::round115::agentos_sb_disposable_runtime_manage,
      agentos::round115::agentos_sb_egress_proxy_allowlist_get,
      agentos::round115::agentos_sb_egress_proxy_allowlist_set,
      agentos::round115::agentos_sb_egress_proxy_allowlist_manage,
      agentos::round115::agentos_sb_secrets_outside_sandbox_get,
      agentos::round115::agentos_sb_secrets_outside_sandbox_set,
      agentos::round115::agentos_sb_secrets_outside_sandbox_manage,
      agentos::round115::agentos_sb_readonly_root_fs_get,
      agentos::round115::agentos_sb_readonly_root_fs_set,
      agentos::round115::agentos_sb_readonly_root_fs_manage,
      agentos::round115::agentos_sb_capability_drop_get,
      agentos::round115::agentos_sb_capability_drop_set,
      agentos::round115::agentos_sb_capability_drop_manage,
      agentos::round115::agentos_sb_per_task_tool_scope_get,
      agentos::round115::agentos_sb_per_task_tool_scope_set,
      agentos::round115::agentos_sb_per_task_tool_scope_manage,
      agentos::round115::agentos_sb_short_lived_credentials_get,
      agentos::round115::agentos_sb_short_lived_credentials_set,
      agentos::round115::agentos_sb_short_lived_credentials_manage,
      agentos::round115::agentos_sb_policy_outside_model_get,
      agentos::round115::agentos_sb_policy_outside_model_set,
      agentos::round115::agentos_sb_policy_outside_model_manage,
      agentos::round115::agentos_sb_blast_radius_bound_get,
      agentos::round115::agentos_sb_blast_radius_bound_set,
      agentos::round115::agentos_sb_blast_radius_bound_manage,
      agentos::round115::agentos_sb_snapshot_rollback_get,
      agentos::round115::agentos_sb_snapshot_rollback_set,
      agentos::round115::agentos_sb_snapshot_rollback_manage,
    ])
    .build(tauri::generate_context!())
    .expect("error while building tauri application")
    .run(|app_handle, event| {
      if matches!(event, tauri::RunEvent::Exit) {
        #[cfg(desktop)]
        if let Some(mgr) = app_handle.try_state::<Arc<SessionManager>>() {
          mgr.shutdown_local_services();
        }
        extensions::on_app_exit();
        singbox_sidecar::shutdown_all();
      }
      #[cfg(target_os = "macos")]
      if let tauri::RunEvent::Reopen {
        has_visible_windows: false,
        ..
      } = event
      {
        if let Some(win) = app_handle.get_window("main") {
          let _ = win.unminimize();
          let _ = win.show();
          let _ = win.set_focus();
        }
      }
      #[cfg(mobile)]
      if let tauri::RunEvent::Resumed = event {
        if let Some(mgr) = app_handle.try_state::<Arc<SessionManager>>() {
          mgr.trigger_cloud_pull_on_resume(app_handle, 60_000);
        }
      }
      #[cfg(all(not(target_os = "macos"), not(mobile)))]
      let _ = app_handle;
    });
}
