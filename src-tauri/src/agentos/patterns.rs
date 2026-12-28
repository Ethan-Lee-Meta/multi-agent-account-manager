//! 阶段 3：模式/SOP 模板库 + 技能中央库 + 团队预设（设计 v2.1）。
//! - 模板是可复用对象：阶段/角色槽位/输入输出类型/确认门，预置含
//!   研究报告、PEER、DOE、评审流等（复用 mod::builtin_templates 展开，
//!   不重写）；可编辑/复制/版本，一键建目标走既有任务图创建。
//! - 技能中央库：在既有 skills 表之上加目录（哈希/版本）、Collection
//!   分组、最小加载（先计划预览、确认后才取正文）、分发到账号/角色/
//!   项目（默认不自动分发，未确认只回预览不落库）。
//! - 团队预设：角色组合一键套用到项目，角色绑定只给能力池路由建议，
//!   不自动切号、不自动绑账号。
use super::round5::sha256_hex;
use super::store::{now_ms, Goal, Store};
use super::{builtin_templates, create_goal_in_store, with_store, TemplateNode};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use tauri::AppHandle;

// ---------- 数据结构 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatternStage {
  pub key: String,
  pub title: String,
  pub kind: String, // task / verify / approval / classify / extract
  pub role: String, // 角色槽位
  pub input_type: String,
  pub output_type: String,
  pub gate: String, // none / confirm / review
  pub prompt: String,
  #[serde(default)]
  pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatternTemplate {
  pub key: String,
  pub name: String,
  pub description: String,
  pub stages: Vec<PatternStage>,
  pub version: i64,
  pub builtin: bool,
  pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamRole {
  pub role: String,
  pub pool_capability: String, // 能力池类别：文案/生图/视频/视觉审阅
  #[serde(default)]
  pub skills: Vec<String>,
  pub duty: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamPreset {
  pub key: String,
  pub name: String,
  pub description: String,
  pub roles: Vec<TeamRole>,
  pub version: i64,
  pub builtin: bool,
}

// ---------- 表与种子 ----------

pub fn ensure_tables(s: &Store) -> Result<(), String> {
  s.conn.execute_batch(
    "CREATE TABLE IF NOT EXISTS pattern_templates(
       key TEXT PRIMARY KEY, name TEXT, description TEXT,
       stages_json TEXT, version INTEGER DEFAULT 1,
       builtin INTEGER DEFAULT 0, created_at_ms INTEGER,
       updated_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS pattern_versions(
       id TEXT PRIMARY KEY, template_key TEXT, version INTEGER,
       stages_json TEXT, created_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS skill_collections(
       id TEXT PRIMARY KEY, name TEXT UNIQUE, description TEXT,
       created_at_ms INTEGER, updated_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS skill_collection_items(
       collection_id TEXT, skill_name TEXT,
       PRIMARY KEY(collection_id, skill_name));
     CREATE TABLE IF NOT EXISTS skill_assignments(
       id TEXT PRIMARY KEY, skill_name TEXT, target_kind TEXT,
       target_id TEXT, skill_hash TEXT, created_at_ms INTEGER,
       UNIQUE(skill_name, target_kind, target_id));
     CREATE TABLE IF NOT EXISTS team_presets(
       key TEXT PRIMARY KEY, name TEXT, description TEXT,
       roles_json TEXT, version INTEGER DEFAULT 1,
       builtin INTEGER DEFAULT 0, created_at_ms INTEGER,
       updated_at_ms INTEGER);
     CREATE TABLE IF NOT EXISTS project_roles(
       id TEXT PRIMARY KEY, board_id TEXT, preset_key TEXT,
       role TEXT, pool_capability TEXT, skills_json TEXT,
       duty TEXT, created_at_ms INTEGER);",
  ).map_err(|e| e.to_string())?;
  seed(s)
}

fn stage(key: &str, title: &str, kind: &str, role: &str,
         input: &str, output: &str, gate: &str, prompt: &str,
         deps: &[&str]) -> PatternStage {
  PatternStage {
    key: key.into(), title: title.into(), kind: kind.into(),
    role: role.into(), input_type: input.into(),
    output_type: output.into(), gate: gate.into(),
    prompt: prompt.into(),
    depends_on: deps.iter().map(|d| d.to_string()).collect(),
  }
}

/// 预置模板：研究报告/评审流为阶段 3 新增，其余由既有
/// builtin_templates 映射（角色槽位按节点 kind 推定，可编辑）。
pub fn builtin_patterns() -> Vec<PatternTemplate> {
  let mut out = vec![
    PatternTemplate {
      key: "research".into(), name: "研究报告".into(),
      description: "总控拆子题→用户确认→并行检索→冷启动交叉评审→带引用撰写→验收核对".into(),
      version: 1, builtin: true, updated_at_ms: 0,
      stages: vec![
        stage("split", "拆子题", "task", "总控", "目标", "子题清单", "none",
              "把目标拆成可并行检索的子题，每题给出检索要点。", &[]),
        stage("confirm", "确认子题清单", "approval", "用户", "子题清单", "确认结果", "confirm",
              "人工确认子题清单后继续。", &["split"]),
        stage("research", "并行检索", "task", "检索", "子题", "带引用证据", "none",
              "逐子题检索，证据必须带来源链接，区分事实与推测。", &["confirm"]),
        stage("review", "冷启动交叉评审", "verify", "冷审", "证据与初稿", "评审意见", "review",
              "只读产物挑引用与逻辑缺口，不共享研究过程上下文。", &["research"]),
        stage("write", "撰写报告", "task", "撰写", "证据+评审意见", "带引用报告", "none",
              "结论先行撰写报告，关键结论标注引用。", &["review"]),
        stage("acceptance", "验收核对", "verify", "验收", "报告+验收清单", "验收对照表", "review",
              "按验收清单逐项核对引用与结论，给出通过/不通过/未验证。", &["write"]),
      ],
    },
    PatternTemplate {
      key: "review_flow".into(), name: "评审流".into(),
      description: "初稿→冷启动评审→修订→终检（大象/金鱼审查）".into(),
      version: 1, builtin: true, updated_at_ms: 0,
      stages: vec![
        stage("draft", "初稿", "task", "撰写", "目标", "初稿", "none",
              "完成初稿，关键结论标注依据。", &[]),
        stage("cold_review", "冷启动评审", "verify", "冷审", "初稿", "评审意见", "review",
              "只读初稿，挑逻辑与证据缺口。", &["draft"]),
        stage("revise", "修订", "task", "撰写", "初稿+评审意见", "修订稿", "none",
              "逐条回应评审意见并修订。", &["cold_review"]),
        stage("final_check", "终检", "verify", "验收", "修订稿", "终检结论", "review",
              "终检是否达到交付标准。", &["revise"]),
      ],
    },
    PatternTemplate {
      key: "commerce_video".into(), name: "带货视频".into(),
      description: "选品分析→选品确认→选题策划→带货剧本→剧本确认→分镜设计→接触表定版→生成前Lint→关键帧出图→选图确认→图生视频→成片检查→发布文案".into(),
      // v2：关键帧/图生视频改 media_image/media_video 真实媒体节点
      // （旧版为 task 文本节点，只产出文字不产图/视频）；种子升级见 seed()
      // v3：Build #24 成片检查未过修复——口播字数/时长预算防尾音截断、
      // 字幕逐句落位、商品部件颜色逐项锁定、成片转写核对。
      // v4：Build #25 修复——媒体数量判定（不足判失败）、shot_range 默认
      // 覆盖全部分镜、拼接成片必需、选图逐图颜色清单核对。
      // v5：借鉴 8 Skills 视频流水线形态（raphaelbgr/ai-video-prompting、
      // uniqaiapp/video-director、agbelemi/google-flow-scripting-skill，MIT，
      // 只借形态、文案自写）——@Product 句柄+每镜自包含重述+相邻镜头
      // 连续性审计、镜头纪律、生成前 Lint 门、接触表低清定版、成本预估
      // 上限、结构化产物（storyboard/continuity/lint/cost）。
      // v6：Build v5 重跑修复——出图单轮只回 4/16（账号单回复媒体上限），
      // 引擎改为同账号逐批补发缺失镜头直至数量达标；Ineligible 账号
      // 标记排除出自动换账号/默认派发候选，不再切回小豆协议派发。
      version: 6, builtin: true, updated_at_ms: 0,
      stages: vec![
        stage("product_analysis", "选品分析", "task", "选品", "商品信息/品类/价格带", "选品分析表", "none",
              "做选品分析：目标人群与使用场景、核心痛点、卖点排序（功能/价格/信任背书）、竞品对比、价格与佣金/利润空间、风险与合规红线（夸大宣传、功效承诺）。验收：给出推荐/不推荐结论与理由，卖点不超过 3 个且可被画面演示。", &[]),
        stage("confirm_product", "选品确认", "approval", "用户", "选品分析表", "确认结果", "confirm",
              "人工确认选品与主卖点后继续；不确认则停在此处调整商品或卖点。", &["product_analysis"]),
        stage("topic", "选题策划", "task", "策划", "选品结论+主卖点", "选题方案", "none",
              "策划带货选题：给出 3 个选题角度（痛点型/对比型/场景型），每个含前 3 秒钩子、目标人群、预期完播点，推荐 1 个并说明理由。验收：钩子一句话说清痛点或反差，不用虚假承诺。", &["confirm_product"]),
        stage("script", "带货剧本", "task", "编剧", "选题方案+卖点", "口播剧本", "none",
              "写 30-45 秒竖屏带货口播剧本：0-3 秒钩子抓痛点→场景演示卖点→对比/证据→价格锚点→行动号召（点击购物车/评论区）。每句标注起止秒、字数与画面：中文口播按约 4 字/秒预算，每句字数不得超过该句时长×4，句尾另留 0.3 秒气口；超字数就删字或延时长，禁止靠加速念完（Build #24 镜头 1/7 尾音被截断即源于此）。验收：逐句字数/时长表齐全且每句不超预算、总时长可控、卖点有画面演示、行动号召明确、无违规功效词。", &["topic"]),
        stage("confirm_script", "剧本确认", "approval", "用户", "口播剧本", "确认结果", "confirm",
              "人工确认剧本（钩子、卖点、价格话术、行动号召）后继续出图。", &["script"]),
        stage("storyboard", "分镜设计", "task", "视觉", "口播剧本", "分镜表+出图提示词", "none",
              "把剧本拆成分镜并输出结构化产物 storyboard.json（字段：shot_id/时长/景别/运镜/动作/口播句/字幕/商品露出/@Product 设定引用）+ continuity_ledger（相邻镜头衔接表：人物位置/服装/道具/空间/时间/商品朝向逐对核对）。先定义产品句柄 @Product：包装形态、部件颜色（盖/身/logo/配件）、logo 位置与大小、手持方式写成一段固定设定，后续每镜头提示词自包含逐字重述 @Product 设定（不依赖上文记忆，单镜拿出来也能生成一致商品）。镜头纪律：一镜头只用一种运镜、最多 2 个动作节拍；状态变化（开盖/使用前后/换装/物品出现消失）靠切镜实现，禁止在同一镜头内变形完成；说话者用标签（如【口播】/【人物A】）不用代词。每镜头景别、主体动作、商品露出方式，并给出中文与英文出图提示词（竖屏 9:16、真实生活场景、商品清晰可辨）。每镜头时长=对应口播句时长+0.5 秒尾帧，不得把口播句硬塞进更短镜头；字幕逐句写原文并标起止秒（不是只写要点），供视频阶段烧录/挂字幕轨；另列商品部件颜色清单（盖、身、logo、配件分别写死颜色/材质，源自商品资产锁，未给标待确认），每镜提示词逐字复用该清单。验收：storyboard.json 与 continuity_ledger 齐全、镜头数与剧本句数对应、每镜时长覆盖口播句、字幕逐句带时间、@Product 设定与部件颜色清单齐全且每镜自包含重述、镜头纪律（单运镜/≤2动作/状态切镜/说话者标签）逐镜达标，商品每镜可辨认。", &["confirm_script"]),
        stage("contact_sheet", "接触表定版", "task", "视觉", "storyboard.json+continuity_ledger", "分镜接触表+成本预估", "none",
              "做分镜接触表定版（先定版再花生成额度）：按镜头时长排格——4 秒镜头 2 格、6/8 秒 3 格、10 秒 2×2 四格，每格标镜头号/景别/动作节拍/@Product 露出面；先用低清/便宜模型或草图定版构图与衔接，定版通过后才进高清关键帧与视频，禁止直接高清抽卡。同时输出 cost_estimate：按「成片时长×每条合格所需尝试数×单价/额度」估算出图与视频总消耗并给出上限，超上限须回分镜删镜头或降规格，不得边生成边超支。验收：接触表覆盖全部镜头且格数合规格、continuity_ledger 相邻衔接无冲突、cost_estimate 有总数与上限。", &["storyboard"]),
        stage("preflight_lint", "生成前Lint", "verify", "审核", "分镜接触表+剧本+storyboard.json", "lint_report", "review",
              "生成前 Lint（不过不进生成）：逐项查并输出结构化 lint_report（每条：镜头号|严重度|规则|问题|改法）：①指令冲突（同镜多运镜、动作>2、状态变化未切镜、时长装不下口播句）；②夸大与违禁词、功效承诺；③价格/优惠口径与资产锁一致，未知价格不得写死；④字幕与口播逐句一致且带起止秒；⑤@Product 设定每镜自包含重述、logo/包装未被提示词改写；⑥相邻镜头连续性（人物/服装/道具/空间/商品朝向）与 continuity_ledger 一致；⑦cost_estimate 未超上限。任一严重项不通过，结论为不通过并指明回哪个阶段改，不得带病进入出图/视频。", &["contact_sheet"]),
        stage("keyframe", "素材/关键帧出图", "media_image", "视觉", "分镜表+出图提示词", "候选关键帧图", "none",
              "按分镜提示词生成关键帧候选图（走生图能力池），每镜头至少 2 张候选，先按接触表低清定版构图再出高清候选，商品外观与卖点演示一致；每镜提示词自包含重述 @Product 设定（包装/颜色/logo 位置/手持方式）；商品部件颜色/材质逐项与分镜的部件颜色清单一致（盖、身、logo、配件分开核对），所有镜头共用同一外观锚点，任一部件变色即废图重出、不得混入候选。生成时逐镜头标注镜头号；单轮回复媒体有上限时引擎会自动同账号逐批补发缺失镜头，配合逐批只生成点名镜头、不要重复已生成镜头。验收：每个分镜镜头至少 2 张候选（总数=镜头数×2，补发后仍不足节点判失败并命名缺失镜头）、候选图可并排对比，商品不变形、部件颜色逐镜一致、文字不乱码。", &["preflight_lint"]),
        stage("confirm_image", "选图确认", "approval", "用户", "候选关键帧图", "选定关键帧", "confirm",
              "人工并排选图确认采用版本后，才进入图生视频（避免视频额度浪费在废图上）。选图时逐图核对部件颜色清单：每张候选图按盖/身/logo/配件逐项与分镜部件颜色清单对照，任一部件颜色不一致（如深色盖配浅色盖混入）该图直接废弃不得选定，缺镜头候选须回关键帧节点补图；同时核对每个分镜镜头都有候选图，缺镜头不得进入图生视频。", &["keyframe"]),
        stage("video", "图生视频", "media_video", "视频", "选定关键帧+分镜表", "带货视频片段", "none",
              "按镜头范围变量 shot_range（默认覆盖分镜全部镜头，可改目标变量）逐镜头图生视频（走视频能力池）：范围内每镜头各生成一段并标注镜头号，并必须另给 1 条按顺序拼接的完整成片（必需产物，不得以分段代替）；选定关键帧只作外观锚点，不得只复用单个镜头。每段时长不得短于对应口播句时长+0.5 秒尾帧，禁止 3 秒硬剪截断尾音，念不完就延长该段或回剧本删字；每段必须带逐句字幕（烧录进画面或附字幕轨，文字与剧本原文一致、时间与口播对齐），无字幕视为未完成；商品部件颜色全程与部件颜色清单一致，不得中途变色。镜头纪律：一镜头一运镜、最多 2 个动作节拍、状态变化靠切镜、说话者标签化；每段提示词自包含重述 @Product 设定，相邻段按 continuity_ledger 衔接（人物/道具/空间/商品朝向不跳变）。镜头运动与口播节奏匹配，商品始终清晰，竖屏 9:16。单轮回复媒体有上限时引擎会自动同账号逐批补发缺失镜头段与拼接成片，配合逐批只生成点名镜头段、不要重复已生成段。验收：范围内镜头齐全且含拼接成片（段数+1，补发后仍不足判失败并命名缺失镜头）、每段时长覆盖口播句且尾音完整、字幕逐句存在并对齐、部件颜色逐镜一致、画面无明显变形、商品露出达标。", &["confirm_image"]),
        stage("final_check", "成片检查", "verify", "审核", "视频片段+剧本", "成片检查表", "review",
              "成片检查：必须先转写实际口播并逐句与剧本原文对照（转写不了标未验证，不得凭剧本假定口播正确），再查：钩子是否在前 3 秒、每句尾音是否完整未被截断、字幕是否存在且逐句与口播对齐、每段时长是否覆盖对应口播句、商品部件颜色是否逐镜一致、相邻镜头连续性审计（对照 continuity_ledger 查人物/服装/道具/空间/商品朝向跳变）、卖点演示是否清楚、价格与行动号召是否出现、有无违规词与夸大承诺。逐项给通过/不通过/未验证；任一项不通过，结论为不通过并指明要重跑的镜头号与改法，不得只给结论。", &["video"]),
        stage("publish_copy", "发布文案", "task", "策划", "成片检查表+卖点", "发布文案包", "none",
              "写发布文案包：标题（痛点+卖点）、正文卖点清单、话题标签、评论区置顶话术、购物车挂载提醒。验收：标题不夸大、标签与品类相关、行动号召与视频一致。", &["final_check"]),
      ],
    },
  ];
  let names: std::collections::HashMap<&str, (&str, &str)> = [
    ("peer", ("PEER", "计划→执行→表达→评审")),
    ("doe", ("DOE", "数据挖掘→观点注入→表达")),
    ("sop", ("角色 SOP", "产品→架构→开发→评审")),
    ("debate", ("辩论", "正反论证→裁判裁决")),
    ("vote", ("多方案投票", "三方案独立产出→投票汇总")),
    ("score", ("候选打分选优", "三候选→评审打分")),
    ("intake", ("问题分流", "分类→提取→处理→评审")),
    ("groupchat", ("群聊讨论", "主持人+成员轮流发言→汇总")),
    ("ppt", ("PPT 生成", "大纲确认→调研→逐页生成→检查")),
  ].into_iter().collect();
  for (key, nodes) in builtin_templates() {
    let (name, desc) = names.get(key.as_str())
      .copied().unwrap_or((key.as_str(), ""));
    out.push(PatternTemplate {
      key: key.clone(), name: name.into(), description: desc.into(),
      version: 1, builtin: true, updated_at_ms: 0,
      stages: nodes.iter().map(|n| {
        let (role, gate) = match n.kind.as_str() {
          "approval" => ("用户", "confirm"),
          "verify" => ("评审", "review"),
          _ => ("执行", "none"),
        };
        stage(&n.key, &n.title, &n.kind, role, "上游产物", "节点产物",
              gate, &n.prompt,
              &n.depends_on.iter().map(|d| d.as_str()).collect::<Vec<_>>())
      }).collect(),
    });
  }
  out
}

pub fn builtin_presets() -> Vec<TeamPreset> {
  let r = |role: &str, cap: &str, duty: &str| TeamRole {
    role: role.into(), pool_capability: cap.into(),
    skills: vec![], duty: duty.into(),
  };
  vec![
    TeamPreset {
      key: "research_team".into(), name: "研究团队".into(),
      description: "研究报告场景：总控拆题、检索取证、撰写、冷审".into(),
      version: 1, builtin: true,
      roles: vec![
        r("总控", "文案", "拆子题、汇总、验收对照"),
        r("检索", "文案", "并行检索，证据带引用"),
        r("撰写", "文案", "带引用撰写报告"),
        r("冷审", "视觉审阅", "只读产物挑引用与逻辑缺口"),
      ],
    },
    TeamPreset {
      key: "creation_team".into(), name: "创作团队".into(),
      description: "短片/图文创作：编剧、生图、视频、选图审阅".into(),
      version: 1, builtin: true,
      roles: vec![
        r("编剧", "文案", "创意设定与分镜脚本"),
        r("生图", "生图", "概念关键帧生成"),
        r("视频", "视频", "图生视频"),
        r("选图审阅", "视觉审阅", "候选图筛选与质量审阅"),
      ],
    },
    TeamPreset {
      key: "commerce_team".into(), name: "带货团队".into(),
      description: "带货视频场景：选品、策划、编剧、视觉、视频、审核".into(),
      version: 1, builtin: true,
      roles: vec![
        TeamRole { role: "选品".into(), pool_capability: "文案".into(),
          skills: vec!["选品分析".into()], duty: "选品分析与卖点排序".into() },
        TeamRole { role: "策划".into(), pool_capability: "文案".into(),
          skills: vec!["爆款选题".into()], duty: "选题策划与发布文案".into() },
        TeamRole { role: "编剧".into(), pool_capability: "文案".into(),
          skills: vec!["带货剧本".into()], duty: "钩子+演示+行动号召口播剧本".into() },
        TeamRole { role: "视觉".into(), pool_capability: "生图".into(),
          skills: vec!["视频提示词".into()], duty: "分镜设计与关键帧出图".into() },
        TeamRole { role: "视频".into(), pool_capability: "视频".into(),
          skills: vec!["视频提示词".into()], duty: "图生视频与成片合成".into() },
        TeamRole { role: "审核".into(), pool_capability: "视觉审阅".into(),
          skills: vec![], duty: "选图审阅与成片合规检查".into() },
      ],
    },
    TeamPreset {
      key: "dev_team".into(), name: "开发团队".into(),
      description: "软件交付：需求、设计、实现、评审".into(),
      version: 1, builtin: true,
      roles: vec![
        r("产品经理", "文案", "需求与验收标准"),
        r("架构师", "文案", "技术设计"),
        r("开发", "文案", "按设计实现"),
        r("评审", "视觉审阅", "按验收标准评审"),
      ],
    },
  ]
}

fn seed(s: &Store) -> Result<(), String> {
  let now = now_ms();
  for t in builtin_patterns() {
    // 预置模板升级：库中旧版（未被用户编辑升版）自动更新到新版阶段
    // （如带货 v2 媒体节点）；用户编辑过的版本 >= 新版则不覆盖。
    s.conn.execute(
      "INSERT INTO pattern_templates
       (key,name,description,stages_json,version,builtin,created_at_ms,updated_at_ms)
       VALUES(?1,?2,?3,?4,?6,1,?5,?5)
       ON CONFLICT(key) DO UPDATE SET name=?2,description=?3,
         stages_json=?4,version=?6,updated_at_ms=?5
       WHERE pattern_templates.builtin=1
         AND pattern_templates.version < ?6",
      params![t.key, t.name, t.description,
              serde_json::to_string(&t.stages).unwrap(), now, t.version],
    ).map_err(|e| e.to_string())?;
  }
  for p in builtin_presets() {
    s.conn.execute(
      "INSERT OR IGNORE INTO team_presets
       (key,name,description,roles_json,version,builtin,created_at_ms,updated_at_ms)
       VALUES(?1,?2,?3,?4,1,1,?5,?5)",
      params![p.key, p.name, p.description,
              serde_json::to_string(&p.roles).unwrap(), now],
    ).map_err(|e| e.to_string())?;
  }

  for (name, desc, body) in builtin_commerce_skills() {
    s.conn.execute(
      "INSERT OR IGNORE INTO skills
       (id,name,description,body,version,enabled,created_at_ms,updated_at_ms)
       VALUES(?1,?2,?3,?4,1,1,?5,?5)",
      params![format!("builtin:{name}"), name, desc, body, now],
    ).map_err(|e| e.to_string())?;
  }
  // 带货技能包 Collection（只收录已预置技能，幂等）
  let cid = "builtin:commerce-skills";
  s.conn.execute(
    "INSERT OR IGNORE INTO skill_collections VALUES(?1,?2,?3,?4,?4)",
    params![cid, "带货视频技能包", "选品/选题/剧本/视频提示词", now],
  ).map_err(|e| e.to_string())?;
  for (name, _, _) in builtin_commerce_skills() {
    s.conn.execute(
      "INSERT OR IGNORE INTO skill_collection_items VALUES(?1,?2)",
      params![cid, name]).map_err(|e| e.to_string())?;
  }
  Ok(())
}

/// 带货预置技能（简洁可用，种子写入 skills 表，INSERT OR IGNORE 不覆盖用户改动）。
pub fn builtin_commerce_skills() -> Vec<(&'static str, &'static str, &'static str)> {
  vec![
    ("选品分析", "带货选品：人群/痛点/卖点排序/竞品/利润与合规",
     "选品分析框架：1)目标人群与高频场景；2)核心痛点（一句话）；3)卖点排序只留 3 个且能被画面演示；4)竞品价格与差异；5)价格锚点、佣金与利润空间；6)合规红线：不夸大功效、不虚假承诺。输出推荐/不推荐结论+理由。禁止编造未给产品参数，未知标注「待确认」。"),
    ("爆款选题", "带货选题：痛点/对比/场景三角度与前3秒钩子",
     "选题方法：给痛点型、对比型、场景型 3 个角度；每个写前 3 秒钩子（痛点或反差一句话）、目标人群、完播悬念点；推荐 1 个并说明。钩子禁止虚假承诺与绝对化用语。"),
    ("带货剧本", "30-45秒竖屏口播：钩子→演示→证据→价格→行动号召",
     "剧本结构（30-45 秒竖屏）：0-3 秒钩子抓痛点；3-20 秒场景演示主卖点；20-30 秒对比或证据；30-38 秒价格锚点；最后行动号召（点购物车/评论区）。每句标起止秒、字数与画面：中文口播约 4 字/秒，每句字数≤时长×4、句尾留 0.3 秒气口，超了删字或延时长，不加速念；卖点必须有画面演示。"),
    ("视频提示词", "关键帧出图与图生视频提示词：竖屏/商品清晰/镜头运动",
     "提示词要点：竖屏 9:16、真实生活场景、商品主体清晰可辨且不变形、人物动作与口播对应；商品部件颜色（盖/身/logo/配件）逐项写死并逐镜复用，变色即废图；出图给中英文提示词，图生视频写明镜头运动（推/拉/跟随）与时长，每段时长≥口播句时长+0.5 秒尾帧、不硬剪尾音；字幕逐句原文烧录或挂字幕轨并与口播对齐，无字幕不算完成。"),
    // v4 预置（形态借鉴导演/带货剧情 Skill 研究，文案自写不抄原文）
    ("导演Skill", "参考片拆解→锚点锁帧→图生视频减法",
     "导演流程：1)拆参考片：钩子/机位焦段/布光材质/声场/反塑料护栏五维出参数表；2)编译成可复用规则（换商品只换主体，参数不变）；3)先出首帧候选，锚点前缀（材质/光源/色调）逐字复用锁一致性；4)图生视频减法：提示词只写 1 个机位运动+1 个微动+声音层，删虚词。吐稿前自检：锚点逐字一致、字数达标、无虚假承诺。"),
    ("生成前Lint", "出图/视频前质检：冲突/违禁词/价格口径/字幕口播/Logo改写",
     "生成前逐项检查并输出 lint_report（镜头号|严重度|规则|问题|改法）：同镜多运镜或动作过多、状态变化未切镜、时长装不下口播、夸大违禁词与功效承诺、价格口径与资产锁不一致、字幕与口播不一致、@Product 设定未逐镜重述或 logo 被改写、相邻镜头连续性冲突、成本预估超上限。严重项不过不进生成，指明回改阶段。形态借鉴开源视频 Skill 流水线（MIT），文案自写。"),
    ("接触表定版", "分镜接触表规格+低清定版+成本预估上限",
     "按镜头时长排接触表：4 秒 2 格、6/8 秒 3 格、10 秒 2×2 四格，标镜头号/景别/动作/@Product 露出面；先低清或草图定版构图与衔接，通过再高清生成。同步出 cost_estimate：成片时长×合格尝试数×单价，给总数与上限，超限先删镜头或降规格。形态借鉴开源视频 Skill 流水线（MIT），文案自写。"),
    ("带货剧情Skill", "卖点痛点→冲突反转→钩子→产品出场→转化收口",
     "剧情带货结构：先定产品卖点与人群痛点；前 3 秒冲突/反差钩子；人物关系张力承载植入，产品在痛点峰值出场演示；对比或证据收信任；价格锚点+行动号召收口。禁止编造参数与功效承诺，未知标待确认。"),
  ]
}

// ---------- 校验（纯逻辑） ----------

pub fn validate_stages(stages: &[PatternStage]) -> Result<(), String> {
  if stages.is_empty() {
    return Err("模板至少要有一个阶段".into());
  }
  let mut keys = HashSet::new();
  for st in stages {
    if st.key.trim().is_empty() || !keys.insert(st.key.clone()) {
      return Err(format!("阶段 key 为空或重复: {}", st.key));
    }
    if !["task", "verify", "approval", "classify", "extract",
          "media_image", "media_video"]
      .contains(&st.kind.as_str()) {
      return Err(format!("阶段 {} kind 不合法: {}", st.key, st.kind));
    }
    if !["none", "confirm", "review"].contains(&st.gate.as_str()) {
      return Err(format!("阶段 {} gate 不合法: {}", st.key, st.gate));
    }
  }
  for st in stages {
    for d in &st.depends_on {
      if !keys.contains(d) {
        return Err(format!("阶段 {} 依赖不存在的阶段 {}", st.key, d));
      }
      if d == &st.key {
        return Err(format!("阶段 {} 不能依赖自己", st.key));
      }
    }
  }
  // 环检测（Kahn）
  let mut done: HashSet<&str> = HashSet::new();
  loop {
    let ready: Vec<&str> = stages.iter()
      .filter(|st| !done.contains(st.key.as_str())
        && st.depends_on.iter().all(|d| done.contains(d.as_str())))
      .map(|st| st.key.as_str()).collect();
    if ready.is_empty() { break; }
    for k in ready { done.insert(k); }
  }
  if done.len() != stages.len() {
    return Err("模板阶段存在依赖环".into());
  }
  Ok(())
}

/// 模板当前版本（媒体逐镜头幂等键用）；模板不存在返回 0。
pub fn template_version(s: &Store, key: &str) -> i64 {
  if ensure_tables(s).is_err() { return 0; }
  s.conn.query_row(
    "SELECT version FROM pattern_templates WHERE key=?1", params![key],
    |r| r.get::<_, i64>(0)).unwrap_or(0)
}

fn load_template(s: &Store, key: &str) -> Result<PatternTemplate, String> {
  ensure_tables(s)?;
  s.conn.query_row(
    "SELECT key,name,description,stages_json,version,builtin,updated_at_ms
     FROM pattern_templates WHERE key=?1", params![key],
    |r| Ok(PatternTemplate {
      key: r.get(0)?, name: r.get(1)?, description: r.get(2)?,
      stages: serde_json::from_str(&r.get::<_, String>(3)?)
        .unwrap_or_default(),
      version: r.get(4)?, builtin: r.get::<_, i64>(5)? != 0,
      updated_at_ms: r.get(6)?,
    }),
  ).map_err(|_| format!("模板不存在: {key}"))
}

// ---------- 模板命令 ----------

#[tauri::command]
pub fn agentos_pattern_list(
  app: AppHandle,
) -> Result<Vec<PatternTemplate>, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let mut stmt = s.conn.prepare(
      "SELECT key FROM pattern_templates ORDER BY builtin DESC, key",
    ).map_err(|e| e.to_string())?;
    let keys: Vec<String> = stmt.query_map([], |r| r.get(0))
      .map_err(|e| e.to_string())?
      .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    keys.iter().map(|k| load_template(s, k)).collect()
  })
}

/// 保存模板（新建或编辑）：编辑留版本快照、version+1。
/// 预置模板可编辑（改动留痕），删除受保护（先复制再改删副本）。
#[tauri::command]
pub fn agentos_pattern_save(
  app: AppHandle, key: String, name: String, description: String,
  stages_json: String,
) -> Result<PatternTemplate, String> {
  let stages: Vec<PatternStage> = serde_json::from_str(&stages_json)
    .map_err(|e| format!("stages_json 解析失败: {e}"))?;
  validate_stages(&stages)?;
  if key.trim().is_empty() || name.trim().is_empty() {
    return Err("模板 key 与名称不能为空".into());
  }
  with_store(&app, |s| {
    ensure_tables(s)?;
    let now = now_ms();
    let existing: Option<(i64, String)> = s.conn.query_row(
      "SELECT version,stages_json FROM pattern_templates WHERE key=?1",
      params![key], |r| Ok((r.get(0)?, r.get(1)?))).ok();
    match existing {
      Some((version, old)) => {
        s.conn.execute(
          "INSERT INTO pattern_versions VALUES(?1,?2,?3,?4,?5)",
          params![uuid::Uuid::new_v4().to_string(), key, version, old, now],
        ).map_err(|e| e.to_string())?;
        s.conn.execute(
          "UPDATE pattern_templates SET name=?1,description=?2,
           stages_json=?3,version=?4,updated_at_ms=?5 WHERE key=?6",
          params![name, description,
                  serde_json::to_string(&stages).unwrap(),
                  version + 1, now, key],
        ).map_err(|e| e.to_string())?;
      }
      None => {
        s.conn.execute(
          "INSERT INTO pattern_templates
           (key,name,description,stages_json,version,builtin,created_at_ms,updated_at_ms)
           VALUES(?1,?2,?3,?4,1,0,?5,?5)",
          params![key, name, description,
                  serde_json::to_string(&stages).unwrap(), now],
        ).map_err(|e| e.to_string())?;
      }
    }
    load_template(s, &key)
  })
}

#[tauri::command]
pub fn agentos_pattern_copy(
  app: AppHandle, key: String, new_key: String,
) -> Result<PatternTemplate, String> {
  with_store(&app, |s| {
    let t = load_template(s, &key)?;
    if new_key.trim().is_empty() {
      return Err("新模板 key 不能为空".into());
    }
    let now = now_ms();
    s.conn.execute(
      "INSERT INTO pattern_templates
       (key,name,description,stages_json,version,builtin,created_at_ms,updated_at_ms)
       VALUES(?1,?2,?3,?4,1,0,?5,?5)",
      params![new_key, format!("{}（副本）", t.name), t.description,
              serde_json::to_string(&t.stages).unwrap(), now],
    ).map_err(|_| format!("模板 key 已存在: {new_key}"))?;
    load_template(s, &new_key)
  })
}

#[tauri::command]
pub fn agentos_pattern_delete(
  app: AppHandle, key: String,
) -> Result<(), String> {
  with_store(&app, |s| {
    let t = load_template(s, &key)?;
    if t.builtin {
      return Err("预置模板不能删除，可复制后编辑副本".into());
    }
    s.conn.execute("DELETE FROM pattern_versions WHERE template_key=?1",
      params![key]).map_err(|e| e.to_string())?;
    s.conn.execute("DELETE FROM pattern_templates WHERE key=?1",
      params![key]).map_err(|e| e.to_string())?;
    Ok(())
  })
}

/// 带货全阶段共用约束：禁止编造未给产品参数（实测曾编造
/// 40 秒现榨/300ml/Type-C 等未提供参数）。
pub const COMMERCE_NO_FABRICATION: &str =
  "【硬约束】只使用目标/上游明确给出的商品信息：禁止编造未给出的产品参数   （容量、功率、时长、接口、材质、价格、功效、销量、认证等一律不得臆造）；   未知参数必须标注「待确认」，并在产出末尾列出待确认清单。";

/// 模板阶段展开为任务图节点（纯逻辑，可测）：角色/输入输出/确认门写入契约段。
pub fn pattern_to_nodes(t: &PatternTemplate) -> Vec<TemplateNode> {
  t.stages.iter().map(|st| TemplateNode {
    key: st.key.clone(),
    title: st.title.clone(),
    kind: st.kind.clone(),
    prompt: format!(
      "{}{}\n\n[任务契约] 角色槽位：{}；输入：{}；输出：{}；确认门：{}",
      st.prompt,
      if t.key == "commerce_video" {
        format!("\n\n{COMMERCE_NO_FABRICATION}")
      } else { String::new() },
      st.role, st.input_type, st.output_type, st.gate),
    depends_on: st.depends_on.clone(),
  }).collect()
}

/// 从模板一键建目标：阶段展开为任务图（复用既有创建路径），
/// 角色槽位/输入输出/确认门写入节点 prompt 契约段。
#[tauri::command]
pub fn agentos_pattern_create_goal(
  app: AppHandle, key: String, title: String, input: String,
  budget_limit: f64,
) -> Result<Goal, String> {
  with_store(&app, |s| {
    let t = load_template(s, &key)?;
    validate_stages(&t.stages)?;
    let nodes = pattern_to_nodes(&t);
    create_goal_in_store(s, title, input, key, budget_limit, &nodes)
  })
}

// ---------- 技能中央库 ----------

fn skill_rows(s: &Store) -> Result<Vec<serde_json::Value>, String> {
  let mut stmt = s.conn.prepare(
    "SELECT name,description,body,version,enabled FROM skills ORDER BY name",
  ).map_err(|e| e.to_string())?;
  let rows = stmt.query_map([], |r| {
    let body: String = r.get(2)?;
    Ok(serde_json::json!({
      "name": r.get::<_, String>(0)?,
      "description": r.get::<_, String>(1)?,
      "version": r.get::<_, i64>(3)?,
      "enabled": r.get::<_, i64>(4)? != 0,
      "bodyChars": body.chars().count(),
      "sha256": sha256_hex(&body),
    }))
  }).map_err(|e| e.to_string())?;
  rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

/// 中央库总览：技能目录（版本+哈希，不含正文）+ Collection + 分发记录。
#[tauri::command]
pub fn agentos_skill_library(
  app: AppHandle,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let mut stmt = s.conn.prepare(
      "SELECT c.id,c.name,c.description,
              GROUP_CONCAT(i.skill_name) FROM skill_collections c
       LEFT JOIN skill_collection_items i ON i.collection_id=c.id
       GROUP BY c.id ORDER BY c.name",
    ).map_err(|e| e.to_string())?;
    let collections: Vec<serde_json::Value> = stmt.query_map([], |r| {
      let items: Option<String> = r.get(3)?;
      Ok(serde_json::json!({
        "id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?,
        "description": r.get::<_, String>(2)?,
        "skills": items.map(|v| v.split(',')
          .map(|x| x.to_string()).collect::<Vec<_>>())
          .unwrap_or_default(),
      }))
    }).map_err(|e| e.to_string())?
      .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    let mut stmt = s.conn.prepare(
      "SELECT skill_name,target_kind,target_id,skill_hash,created_at_ms
       FROM skill_assignments ORDER BY created_at_ms DESC",
    ).map_err(|e| e.to_string())?;
    let assignments: Vec<serde_json::Value> = stmt.query_map([], |r| {
      Ok(serde_json::json!({
        "skill": r.get::<_, String>(0)?,
        "targetKind": r.get::<_, String>(1)?,
        "targetId": r.get::<_, String>(2)?,
        "skillHash": r.get::<_, String>(3)?,
        "createdAtMs": r.get::<_, i64>(4)?,
      }))
    }).map_err(|e| e.to_string())?
      .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
      "skills": skill_rows(s)?,
      "collections": collections,
      "assignments": assignments,
    }))
  })
}

#[tauri::command]
pub fn agentos_skill_collection_save(
  app: AppHandle, name: String, description: String,
  skill_names_json: String,
) -> Result<serde_json::Value, String> {
  let names: Vec<String> = serde_json::from_str(&skill_names_json)
    .map_err(|e| format!("skill_names_json 解析失败: {e}"))?;
  if name.trim().is_empty() {
    return Err("Collection 名称不能为空".into());
  }
  with_store(&app, |s| {
    ensure_tables(s)?;
    // 只收录中央库里真实存在的技能，缺失的明示
    let mut missing = vec![];
    for n in &names {
      let ok: bool = s.conn.query_row(
        "SELECT COUNT(*) FROM skills WHERE name=?1", params![n],
        |r| r.get::<_, i64>(0)).map(|c| c > 0).unwrap_or(false);
      if !ok { missing.push(n.clone()); }
    }
    if !missing.is_empty() {
      return Err(format!("技能不存在，未保存: {}", missing.join("、")));
    }
    let now = now_ms();
    let id: String = s.conn.query_row(
      "SELECT id FROM skill_collections WHERE name=?1", params![name],
      |r| r.get(0)).unwrap_or_else(|_| uuid::Uuid::new_v4().to_string());
    s.conn.execute(
      "INSERT INTO skill_collections VALUES(?1,?2,?3,?4,?4)
       ON CONFLICT(name) DO UPDATE SET description=?3,updated_at_ms=?4",
      params![id, name, description, now],
    ).map_err(|e| e.to_string())?;
    s.conn.execute(
      "DELETE FROM skill_collection_items WHERE collection_id=?1",
      params![id]).map_err(|e| e.to_string())?;
    for n in &names {
      s.conn.execute(
        "INSERT OR IGNORE INTO skill_collection_items VALUES(?1,?2)",
        params![id, n]).map_err(|e| e.to_string())?;
    }
    Ok(serde_json::json!({"id": id, "name": name, "skills": names}))
  })
}

/// 最小加载·计划预览：按任务检索相关技能，只回计划
/// （名称/版本/哈希/字数/匹配分），不加载正文；确认后走 load_confirm。
#[tauri::command]
pub fn agentos_skill_load_plan(
  app: AppHandle, query: String, max_skills: usize,
) -> Result<serde_json::Value, String> {
  if query.trim().is_empty() {
    return Err("任务描述不能为空".into());
  }
  with_store(&app, |s| {
    ensure_tables(s)?;
    let matched = super::round6::match_skills_by_query(s, &query)?;
    let rows = skill_rows(s)?;
    let cap = max_skills.clamp(1, 8);
    let plan: Vec<serde_json::Value> = matched.iter().take(cap)
      .filter_map(|m| {
        let name = m["name"].as_str()?;
        let row = rows.iter().find(|r| r["name"].as_str() == Some(name))?;
        Some(serde_json::json!({
          "name": name, "version": row["version"],
          "sha256": row["sha256"], "bodyChars": row["bodyChars"],
          "score": m["score"],
        }))
      }).collect();
    let total: usize = plan.iter()
      .map(|p| p["bodyChars"].as_u64().unwrap_or(0) as usize).sum();
    Ok(serde_json::json!({
      "query": query, "plan": plan, "totalChars": total,
      "note": "计划预览，未加载正文；确认后才加载以上技能",
    }))
  })
}

/// 最小加载·确认加载：只取确认名单的正文，逐个回哈希供核对。
#[tauri::command]
pub fn agentos_skill_load_confirm(
  app: AppHandle, names_json: String,
) -> Result<Vec<serde_json::Value>, String> {
  let names: Vec<String> = serde_json::from_str(&names_json)
    .map_err(|e| format!("names_json 解析失败: {e}"))?;
  if names.is_empty() || names.len() > 8 {
    return Err("确认加载的技能数须为 1-8 个（最小加载）".into());
  }
  with_store(&app, |s| {
    let mut out = vec![];
    for name in &names {
      let (body, version, enabled): (String, i64, i64) = s.conn.query_row(
        "SELECT body,version,enabled FROM skills WHERE name=?1",
        params![name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
      ).map_err(|_| format!("skill 不存在: {name}"))?;
      if enabled == 0 {
        return Err(format!("skill 已禁用，不加载: {name}"));
      }
      out.push(serde_json::json!({
        "name": name, "version": version,
        "sha256": sha256_hex(&body), "body": body,
      }));
    }
    Ok(out)
  })
}

/// 技能分发到账号/角色/项目：默认不自动分发——confirmed=false
/// 只回预览不落库；true 才保存（带分发时哈希，之后技能更新可比对）。
#[tauri::command]
pub fn agentos_skill_assign(
  app: AppHandle, skill_name: String, target_kind: String,
  target_id: String, confirmed: bool,
) -> Result<serde_json::Value, String> {
  if !["account", "role", "project"].contains(&target_kind.as_str()) {
    return Err("target_kind 须为 account/role/project".into());
  }
  if target_id.trim().is_empty() {
    return Err("分发目标不能为空".into());
  }
  with_store(&app, |s| {
    ensure_tables(s)?;
    let body: String = s.conn.query_row(
      "SELECT body FROM skills WHERE name=?1", params![skill_name],
      |r| r.get(0),
    ).map_err(|_| format!("skill 不存在: {skill_name}"))?;
    let hash = sha256_hex(&body);
    if !confirmed {
      return Ok(serde_json::json!({
        "status": "pending_confirm", "skill": skill_name,
        "targetKind": target_kind, "targetId": target_id,
        "skillHash": hash,
        "note": "未确认，未分发；确认后再次调用并传 confirmed=true",
      }));
    }
    s.conn.execute(
      "INSERT INTO skill_assignments
       (id,skill_name,target_kind,target_id,skill_hash,created_at_ms)
       VALUES(?1,?2,?3,?4,?5,?6)
       ON CONFLICT(skill_name,target_kind,target_id)
       DO UPDATE SET skill_hash=?5,created_at_ms=?6",
      params![uuid::Uuid::new_v4().to_string(), skill_name,
              target_kind, target_id, hash, now_ms()],
    ).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
      "status": "assigned", "skill": skill_name,
      "targetKind": target_kind, "targetId": target_id,
      "skillHash": hash,
    }))
  })
}

// ---------- 团队预设 ----------

fn load_preset(s: &Store, key: &str) -> Result<TeamPreset, String> {
  ensure_tables(s)?;
  s.conn.query_row(
    "SELECT key,name,description,roles_json,version,builtin
     FROM team_presets WHERE key=?1", params![key],
    |r| Ok(TeamPreset {
      key: r.get(0)?, name: r.get(1)?, description: r.get(2)?,
      roles: serde_json::from_str(&r.get::<_, String>(3)?)
        .unwrap_or_default(),
      version: r.get(4)?, builtin: r.get::<_, i64>(5)? != 0,
    }),
  ).map_err(|_| format!("团队预设不存在: {key}"))
}

#[tauri::command]
pub fn agentos_team_preset_list(
  app: AppHandle,
) -> Result<Vec<TeamPreset>, String> {
  with_store(&app, |s| {
    ensure_tables(s)?;
    let mut stmt = s.conn.prepare(
      "SELECT key FROM team_presets ORDER BY builtin DESC, key",
    ).map_err(|e| e.to_string())?;
    let keys: Vec<String> = stmt.query_map([], |r| r.get(0))
      .map_err(|e| e.to_string())?
      .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    keys.iter().map(|k| load_preset(s, k)).collect()
  })
}

#[tauri::command]
pub fn agentos_team_preset_save(
  app: AppHandle, key: String, name: String, description: String,
  roles_json: String,
) -> Result<TeamPreset, String> {
  let roles: Vec<TeamRole> = serde_json::from_str(&roles_json)
    .map_err(|e| format!("roles_json 解析失败: {e}"))?;
  if key.trim().is_empty() || name.trim().is_empty() || roles.is_empty() {
    return Err("预设 key/名称不能为空，角色至少一个".into());
  }
  with_store(&app, |s| {
    ensure_tables(s)?;
    let now = now_ms();
    let version: Option<i64> = s.conn.query_row(
      "SELECT version FROM team_presets WHERE key=?1", params![key],
      |r| r.get(0)).ok();
    match version {
      Some(v) => {
        s.conn.execute(
          "UPDATE team_presets SET name=?1,description=?2,roles_json=?3,
           version=?4,updated_at_ms=?5 WHERE key=?6",
          params![name, description,
                  serde_json::to_string(&roles).unwrap(), v + 1, now, key],
        ).map_err(|e| e.to_string())?;
      }
      None => {
        s.conn.execute(
          "INSERT INTO team_presets
           (key,name,description,roles_json,version,builtin,created_at_ms,updated_at_ms)
           VALUES(?1,?2,?3,?4,1,0,?5,?5)",
          params![key, name, description,
                  serde_json::to_string(&roles).unwrap(), now],
        ).map_err(|e| e.to_string())?;
      }
    }
    load_preset(s, &key)
  })
}

/// 一键套用到项目：写入项目角色表；每角色按能力池类别给路由建议
/// （已有池名+成员数），不自动绑账号、不自动切号。
#[tauri::command]
pub fn agentos_team_preset_apply(
  app: AppHandle, key: String, board_id: String,
) -> Result<serde_json::Value, String> {
  with_store(&app, |s| {
    let preset = load_preset(s, &key)?;
    super::board::ensure_tables(s)?;
    let board_ok: bool = s.conn.query_row(
      "SELECT COUNT(*) FROM boards WHERE id=?1", params![board_id],
      |r| r.get::<_, i64>(0)).map(|c| c > 0).unwrap_or(false);
    if !board_ok {
      return Err(format!("项目不存在: {board_id}"));
    }
    let now = now_ms();
    s.conn.execute(
      "DELETE FROM project_roles WHERE board_id=?1 AND preset_key=?2",
      params![board_id, key]).map_err(|e| e.to_string())?;
    let mut applied = vec![];
    for role in &preset.roles {
      s.conn.execute(
        "INSERT INTO project_roles
         (id,board_id,preset_key,role,pool_capability,skills_json,duty,created_at_ms)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![uuid::Uuid::new_v4().to_string(), board_id, key,
                role.role, role.pool_capability,
                serde_json::to_string(&role.skills).unwrap(),
                role.duty, now],
      ).map_err(|e| e.to_string())?;
      // 能力池路由建议：同类别已有池（只建议，不绑定）
      let pools: Vec<serde_json::Value> = {
        let mut stmt = s.conn.prepare(
          "SELECT p.name, COUNT(m.account_uuid) FROM canvas_pools p
           LEFT JOIN canvas_pool_members m ON m.pool_id=p.id
           WHERE p.capability=?1 GROUP BY p.id",
        ).map_err(|e| e.to_string())?;
        let rows = stmt.query_map(params![role.pool_capability], |r| {
          Ok(serde_json::json!({
            "pool": r.get::<_, String>(0)?,
            "members": r.get::<_, i64>(1)?,
          }))
        }).map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
          .map_err(|e| e.to_string())?
      };
      applied.push(serde_json::json!({
        "role": role.role, "poolCapability": role.pool_capability,
        "duty": role.duty, "suggestedPools": pools,
        "note": if pools.is_empty() {
          "该类别尚无能力池，运行节点时将自动选在线账号（不自动切号）"
        } else { "建议走以上能力池路由，未自动绑定账号" },
      }));
    }
    Ok(serde_json::json!({
      "preset": key, "boardId": board_id, "roles": applied,
    }))
  })
}

#[cfg(test)]
mod pattern_tests {
  use super::*;

  #[test]
  fn builtin_patterns_valid_and_include_research_peer_doe() {
    let pats = builtin_patterns();
    for p in &pats {
      validate_stages(&p.stages).unwrap();
    }
    for k in ["research", "review_flow", "commerce_video", "peer", "doe", "ppt"] {
      assert!(pats.iter().any(|p| p.key == k), "缺预置模板 {k}");
    }
    let research = pats.iter().find(|p| p.key == "research").unwrap();
    assert!(research.stages.iter()
      .any(|s| s.gate == "confirm" && s.kind == "approval"));
  }


  #[test]
  fn commerce_video_pattern_gates_roles_and_goal_expansion() {
    let pats = builtin_patterns();
    let t = pats.iter().find(|p| p.key == "commerce_video").unwrap();
    validate_stages(&t.stages).unwrap();
    assert_eq!(t.stages.len(), 13);
    let gates: Vec<&str> = t.stages.iter()
      .filter(|s| s.kind == "approval").map(|s| s.title.as_str()).collect();
    assert_eq!(gates, ["选品确认", "剧本确认", "选图确认"]);
    assert!(t.stages.iter().all(|s| s.gate != "confirm" || s.kind == "approval"));
    for role in ["选品", "策划", "编剧", "视觉", "视频", "审核"] {
      assert!(t.stages.iter().any(|s| s.role == role), "缺角色 {role}");
    }
    // 关键帧/图生视频是真实媒体节点，不是文本 task（Build #17 实测）
    assert_eq!(t.stages.iter().find(|s| s.key == "keyframe").unwrap().kind,
               "media_image");
    assert_eq!(t.stages.iter().find(|s| s.key == "video").unwrap().kind,
               "media_video");
    // Build #24 成片未过修复：字数预算/字幕落位/部件颜色/转写核对
    let prompt_of = |k: &str| t.stages.iter().find(|s| s.key == k).unwrap().prompt.as_str();
    assert!(prompt_of("script").contains("4 字/秒"));
    assert!(prompt_of("storyboard").contains("部件颜色清单"));
    assert!(prompt_of("keyframe").contains("变色即废图"));
    assert!(prompt_of("video").contains("无字幕视为未完成"));
    assert!(prompt_of("video").contains("禁止 3 秒硬剪截断尾音"));
    assert!(prompt_of("final_check").contains("转写实际口播"));
    // v5：8 Skills 形态——@Product/接触表/Lint门/成本/结构化产物
    assert!(prompt_of("storyboard").contains("@Product"));
    assert!(prompt_of("storyboard").contains("storyboard.json"));
    assert!(prompt_of("storyboard").contains("continuity_ledger"));
    assert!(prompt_of("contact_sheet").contains("cost_estimate"));
    assert!(prompt_of("preflight_lint").contains("lint_report"));
    assert!(prompt_of("preflight_lint").contains("不过不进生成"));
    assert_eq!(t.stages.iter().find(|s| s.key == "keyframe").unwrap()
      .depends_on, ["preflight_lint"]);
    // 一键创建目标展开：节点数=阶段数，依赖与契约段齐全
    let nodes = pattern_to_nodes(t);
    assert!(nodes.iter().all(|n| n.prompt.contains("禁止编造未给出的产品参数")
      && n.prompt.contains("待确认")), "带货节点缺禁编造约束");
    assert_eq!(nodes.len(), 13);
    assert!(nodes.iter().all(|n| n.prompt.contains("[任务契约]")));
    let store = Store::open_memory().unwrap();
    ensure_tables(&store).unwrap();
    let goal = create_goal_in_store(&store, "带货测试".into(),
      "某商品".into(), t.key.clone(), 20.0, &nodes).unwrap();
    let count: i64 = store.conn.query_row(
      "SELECT COUNT(*) FROM task_nodes WHERE goal_id=?1",
      params![goal.id], |r| r.get(0)).unwrap();
    assert_eq!(count, 13);
    // 预置技能种子幂等：重复 ensure 不重复、不覆盖
    ensure_tables(&store).unwrap();
    let skills: i64 = store.conn.query_row(
      "SELECT COUNT(*) FROM skills WHERE id LIKE 'builtin:%'",
      [], |r| r.get(0)).unwrap();
    assert_eq!(skills, 8);
    let items: i64 = store.conn.query_row(
      "SELECT COUNT(*) FROM skill_collection_items WHERE collection_id='builtin:commerce-skills'",
      [], |r| r.get(0)).unwrap();
    assert_eq!(items, 8);
  }

  #[test]
  fn builtin_template_seed_upgrades_old_version_only() {
    let store = Store::open_memory().unwrap();
    ensure_tables(&store).unwrap();
    // 模拟旧库：带货模板停在 v1（task 文本节点）
    store.conn.execute(
      "UPDATE pattern_templates SET version=1, stages_json='[]'
       WHERE key='commerce_video'", []).unwrap();
    ensure_tables(&store).unwrap();
    let upgraded = load_template(&store, "commerce_video").unwrap();
    assert_eq!(upgraded.version, 5);
    assert!(upgraded.stages.iter()
      .any(|s| s.key == "keyframe" && s.kind == "media_image"));
    // 用户编辑升版后不被种子覆盖
    store.conn.execute(
      "UPDATE pattern_templates SET version=6, stages_json='[]'
       WHERE key='commerce_video'", []).unwrap();
    ensure_tables(&store).unwrap();
    let kept = load_template(&store, "commerce_video").unwrap();
    assert_eq!(kept.version, 6);
    assert!(kept.stages.is_empty());
  }

  #[test]
  fn validate_rejects_cycle_dup_and_bad_gate() {
    let cyc = vec![
      stage("a", "A", "task", "执行", "in", "out", "none", "p", &["b"]),
      stage("b", "B", "task", "执行", "in", "out", "none", "p", &["a"]),
    ];
    assert!(validate_stages(&cyc).is_err());
    let dup = vec![
      stage("a", "A", "task", "执行", "in", "out", "none", "p", &[]),
      stage("a", "A2", "task", "执行", "in", "out", "none", "p", &[]),
    ];
    assert!(validate_stages(&dup).is_err());
    let bad = vec![
      stage("a", "A", "task", "执行", "in", "out", "auto", "p", &[]),
    ];
    assert!(validate_stages(&bad).is_err());
  }

  #[test]
  fn builtin_presets_have_roles_and_pool_capabilities() {
    let presets = builtin_presets();
    assert_eq!(presets.len(), 4);
    for p in &presets {
      assert!(!p.roles.is_empty());
      for r in &p.roles {
        assert!(["文案", "生图", "视频", "视觉审阅"]
          .contains(&r.pool_capability.as_str()));
      }
    }
  }
}
