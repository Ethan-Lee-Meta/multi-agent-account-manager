// AgentOS「目标」视图：任务图/事件账本/知识库/定时的最小可用界面。
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { classifyFailure, failureTag } from "./failure";
import { STRUCTURED_MAX_RETRIES, structuredFeedbackPrompt,
  validateStructuredOutput } from "./structured";

// 后端失败事件（Webhook/触发失败）→ 系统通知
void listen<{ title: string; detail: string }>("agentos-failure", (ev) => {
  void invoke("agentos_notify_failure",
    { title: ev.payload.title, detail: ev.payload.detail }).catch(() => {});
}).catch(() => {});

type Goal = { id: string; title: string; template: string; status: string;
  budgetLimit: number; budgetSpent: number };
type Node = { id: string; title: string; kind: string; status: string;
  providerId: string; accountUuid: string; output: string;
  dependsOn?: string[]; prompt?: string };
type DispatchItem = { nodeId: string; title: string; kind: string;
  providerId: string; accountUuid: string; prompt: string; config?: string;
  mediaKind?: string; expectedMediaCount?: number; shotCount?: number;
  templateKey?: string; templateVersion?: number };
type GTrace = { id: string; nodeTitle: string; kind: string; status: string;
  startedAtMs: number; durationMs: number; inputSummary: string;
  outputSummary: string; retries: number; error: string; source: string };
type GAppParam = { name: string; label: string; paramType: string;
  required: boolean; defaultValue: string; options: string[]; source: string };
type KbDoc = { id: string; collection: string; name: string; chunks: number };
type KbHit = { docName: string; text: string; score: number };

let goals: Goal[] = [];
let selected = "";
// 总控首页派发时注入的账号覆盖（dispatchGoal 设置，dispatchAll 优先读取）
let dispatchOverride: { providerId: string; accountUuid: string } | null = null;
let nodes: Node[] = [];
let message = "";
let kbDocs: KbDoc[] = [];
let kbHits: KbHit[] = [];
let dispatching = false;
const gatedNodes = new Set<string>(); // 本轮派发被闸口拦截的节点
type PoolAcc = { id: string; providerId: string; accountUuid: string; label: string;
  enabled: boolean; failCount: number; cooldownUntilMs: number; note: string };
type Memory = { id: string; title: string; content: string; createdAtMs: number };
type Schedule = { id: string; name: string; cron: string; template: string;
  input: string; enabled: boolean; nextRunMs: number;
  overlapPolicy: string; parallelLimit: number; backfill: boolean };
type ScheduleRun = { scheduleName: string; status: string; detail: string;
  scheduledForMs: number; createdAtMs: number };
type TriggerLog = { source: string; detail: string; ok: boolean; createdAtMs: number };
let pool: PoolAcc[] = [];
let memories: Memory[] = [];
let schedules: Schedule[] = [];
let triggerLogs: TriggerLog[] = [];
let overview: Record<string, number> | null = null;
type NoteSum = { id: string; title: string; preview: string; tags: string[];
  pinned: boolean; updatedAtMs: number };
let notes: NoteSum[] = [];
let notifyEnabled = true;
let report = "";
let toolOut = "";
let costStats: { byTemplate: { template: string; goals: number; cost: number }[];
  topGoals: { title: string; cost: number; budget: number; status: string }[] } | null = null;
let replay = "";
let toolRegistry: { name: string; description: string; needsApproval: boolean }[] = [];
let evalHistory: { prompt: string; results: string; createdAtMs: number }[] = [];
let goalVars: Record<string, string> = {};
let compareOut: { label: string; reply: string; score?: number }[] = [];
let goalTraces: GTrace[] = [];
let goalAppParams: GAppParam[] = [];
type Provenance = { scope: string; title: string; template: string;
  generatedAtMs: number; totalCost: number; note: string;
  nodeChain: { title: string; kind: string; status: string;
    providerType: string; model: string; retries: number;
    dependsOnTitles: string[] }[] };
let provenance: Provenance | null = null;
type McpServer = { id: string; name: string; url: string;
  tools: { name: string; description?: string }[];
  credentialRef: string; enabled: boolean };
let mcpServers: McpServer[] = [];
let mcpPublish: { enabled: boolean; hasToken: boolean; endpoint: string;
  tools: { name: string; description: string }[] } | null = null;
let mcpOut = "";
let mcpCallServer = "";
type CredentialInfo = { name: string; kind: string; masked: string;
  credentialRef: string; updatedAtMs: number };
let credentials: CredentialInfo[] = [];
let credStatus: { initialized: boolean; unlocked: boolean; count: number } | null = null;
let scheduleRuns: ScheduleRun[] = [];
type A2aAgent = { id: string; name: string; url: string;
  card: { name?: string; skills?: { id: string; name?: string }[] };
  credentialRef: string; enabled: boolean };
let a2aAgents: A2aAgent[] = [];
let a2aPublish: { enabled: boolean; hasToken: boolean; cardUrl: string;
  endpoint: string; card: { skills: { id: string }[] } } | null = null;
let a2aOut = "";
let a2aPick = "";
let aguiOut = "";
type EvalItem = { id: string; input: string; expected: string;
  assertions: { type: string; value?: string; path?: string }[] };
type EvalDataset = { id: string; name: string; description: string;
  items: EvalItem[] };
let evalDatasets: EvalDataset[] = [];
let evalPick = "";
let evalOut = "";
type SkillMeta = { id: string; name: string; description: string;
  version: number; enabled: boolean; bodyChars: number };
let skills: SkillMeta[] = [];
let skillOut = "";
type TimeoutPolicy = { runTimeoutSecs: number; idleTimeoutSecs: number;
  onTimeout: string; compensationPrompt: string };
let timeoutPolicy: TimeoutPolicy | null = null;
type Feedback = { id: string; nodeId: string; nodeTitle: string; text: string;
  outcome: string; lesson: string; createdAtMs: number };
let feedbacks: Feedback[] = [];
let feedbackOut = "";
type ScopedVar = { key: string; scope: string; name: string; value: string;
  shadowed: boolean };
let scopedVars: ScopedVar[] = [];
type ArtifactGroup = { nodeId: string; nodeTitle: string; name: string;
  latestVersion: number; versions: number; note: string; chars: number;
  preview: string; createdAtMs: number };
let artifactGroups: ArtifactGroup[] = [];
let artifactOut = "";
let otelOut = "";

type CompactionPolicy = { enabled: boolean; maxChars: number; keepRecent: number };
let compactionPolicy: CompactionPolicy | null = null;
let compactionOut = "";
type ElicitField = { name: string; label: string; fieldType: string;
  required: boolean; options: string[]; defaultValue: string };
type ElicitReq = { key: string; mode: string; message: string; url: string;
  fields: ElicitField[]; sensitiveFields: string[] };
type Elicitation = { id: string; serverId: string; serverName: string;
  tool: string; requests: ElicitReq[]; status: string; round: number;
  resultText: string; createdAtMs: number };
let elicitations: Elicitation[] = [];
let elicitationOut = "";
type HandoffPolicy = { enabled: boolean; mode: string; recentN: number;
  maxCharsPerNode: number; includeMetadata: boolean };
let handoffPolicy: HandoffPolicy | null = null;
let handoffOut = "";
let graphOut = "";
let canvasProjects: { id: string; title: string }[] = [];
type ClaimCheck = { id: string; scope: string; ownerId: string; name: string;
  sha256: string; chars: number; preview: string; status: string;
  reference: string; createdAtMs: number };
let claimChecks: ClaimCheck[] = [];
let claimThreshold = 20000;
let claimOut = "";

type PiiPolicy = { enabled: boolean; strategy: string; types: string[];
  applyInput: boolean; applyOutput: boolean };
let piiPolicy: PiiPolicy | null = null;
let piiOut = "";
type ToolEntry = { id: string; name: string; description: string;
  source: string; needsApproval: boolean; score: number };
let toolHits: ToolEntry[] = [];
let toolSelected: string[] = [];
let toolSearchOut = "";
type ApprovalGate = { id: string; goalId: string; title: string;
  planText: string; planHash: string; status: string; escalateTo: string;
  expiresAtMs: number; decidedBy: string; createdAtMs: number };
let approvalGates: ApprovalGate[] = [];
let approvalOut = "";

type MagenticState = { policy: { enabled: boolean; maxRounds: number;
    maxStalls: number; maxResets: number };
  taskLedger: { facts: string; plan: string; guesses: string };
  rounds: number; stalls: number; resets: number; status: string;
  planStatus: string; planGateId: string; nextSpeaker: string;
  history: { round: number; speaker: string; summary: string;
    progressMade: boolean; satisfied: boolean; action: string }[] };
let magentic: MagenticState | null = null;
let magenticOut = "";
type GroupChatPolicy = { enabled: boolean; mode: string; maxRounds: number;
  members: string[]; terminationKeyword: string };
let groupchatPolicy: GroupChatPolicy | null = null;
let groupchatOut = "";
type RubricPolicy = { enabled: boolean; passLine: number;
  maxIterations: number; dimensions: { name: string; weight: number;
    keywords: string[]; minLen: number }[] };
let rubricPolicy: RubricPolicy | null = null;
let rubricOut = "";
type SpecAnchor = { enabled: boolean; text: string; hash: string;
  version: number; requireApproval: boolean; pendingText: string;
  pendingGateId: string };
let specAnchor: SpecAnchor | null = null;
let specOut = "";
type DecisionPolicy = { enabled: boolean; requiredKeywords: string[];
  forbiddenKeywords: string[]; minLen: number; needJson: boolean;
  confidenceField: string; passConfidence: number;
  escalateConfidence: number };
let decisionPolicy: DecisionPolicy | null = null;
let decisionOut = "";
type FlowLabel = { id: string; source: string; origin: string;
  sensitivity: string; preview: string; createdAtMs: number };
let flowLabels: FlowLabel[] = [];
let flowPolicy: { enabled: boolean; maxSensitivity: string;
  action: string } | null = null;
let flowOut = "";
type TodoItem = { id: string; title: string; status: string;
  nodeId: string; createdAtMs: number; doneAtMs: number };
let todoState: { items: TodoItem[]; total: number; done: number;
  percent: number; stalled: boolean; stallNote: string } | null = null;
let dispatchGate: { enabled: boolean; kinds: string[];
  ttlMinutes: number } | null = null;

// 第十一轮状态
type WatchdogState = { policy: { enabled: boolean; stallMinutes: number;
    maxFailed: number; cooldownMinutes: number; action: string;
    driftTerms: string[] };
  alerts: { id: string; kind: string; severity: string; detail: string;
    status: string; createdAtMs: number }[] };
let watchdog: WatchdogState | null = null;
let watchdogOut = "";
type TokenBudgetState = { policy: { enabled: boolean;
    perNodeTokenLimit: number; goalTokenLimit: number;
    costPer1kTokens: number; goalCostLimit: number;
    cacheEnabled: boolean; cachePrefixChars: number };
  usedTokens: number; usedCost: number; calls: number;
  cache: { hits: number; misses: number; savedTokens: number;
    hitRate: number };
  recent: { nodeId: string; promptTokens: number; replyTokens: number;
    cost: number; cacheHit: boolean; createdAtMs: number }[] };
let tokenBudget: TokenBudgetState | null = null;
let tokenBudgetOut = "";
type RouterState = { policy: { enabled: boolean;
    autoGateHighRisk: boolean;
    tiers: { name: string; providerId: string; accountUuid: string;
      maxRisk: string }[];
    highKeywords: string[]; mediumKeywords: string[] };
  history: { nodeId: string; risk: string; score: number; tier: string;
    allowed: boolean; reasons: string[]; createdAtMs: number }[] };
let routerState: RouterState | null = null;
let routerOut = "";
let toolSelector: { enabled: boolean; maxTools: number;
  mode: string } | null = null;
let selectorOut = "";
type CheckpointState = { items: { id: string; label: string;
    createdAtMs: number; nodeTotal: number; nodeDone: number;
    goalStatus: string; eventSeq: number }[];
  autoBeforeDispatch: boolean };
let checkpoints: CheckpointState | null = null;
let checkpointOut = "";
type VerifierState = { policy: { enabled: boolean;
    requiredKeywords: string[]; forbiddenKeywords: string[];
    minLen: number; needJson: boolean; jsonRequiredFields: string[];
    useRubric: boolean; critiqueEnabled: boolean; maxRounds: number };
  history: { nodeId: string; stage: string; passed: boolean;
    detail: string; createdAtMs: number }[] };
let verifierState: VerifierState | null = null;
let verifierOut = "";
type InjectionState = { policy: { enabled: boolean; action: string;
    threshold: number; extraPatterns: string[] };
  history: { stage: string; score: number; action: string;
    detail: string; createdAtMs: number }[] };
let injectionState: InjectionState | null = null;
let injectionOut = "";
type ExperimentState = { policy: { enabled: boolean; mode: string;
    variantInstruction: string; canaryPercent: number;
    minSamples: number; rollbackMargin: number };
  baseline: { samples: number; passRate: number; avgScore: number };
  variant: { samples: number; passRate: number; avgScore: number };
  passRateDiff: number; recommendation: string };
let experimentState: ExperimentState | null = null;
let experimentOut = "";
type HooksState = { policy: { enabled: boolean;
    rules: { name: string; eventPrefix: string; action: string;
      text: string }[] };
  log: { ruleName: string; eventKind: string; action: string;
    detail: string; createdAtMs: number }[] };
let hooksState: HooksState | null = null;
let hooksOut = "";

// 第十二轮状态
type TrajectoryState = { policy: { enabled: boolean;
    sampleRatePercent: number; alertBelow: number };
  history: { score: number; grade: string; sampled: boolean;
    createdAtMs: number }[];
  avgScore: number; trend: string; sampledGoals: number;
  inSample: boolean };
let trajectoryState: TrajectoryState | null = null;
let trajectoryOut = "";
type GroundingState = { policy: { enabled: boolean;
    minCoveragePercent: number; action: string; maxRounds: number;
    requireKbMatch: boolean };
  history: { coverage: number; action: string; detail: string;
    createdAtMs: number }[] };
let groundingState: GroundingState | null = null;
let groundingOut = "";
type ToolGuardState = { policy: { enabled: boolean; action: string;
    maxArgChars: number; checkPii: boolean; riskKeywords: string[] };
  history: { tool: string; action: string; detail: string;
    createdAtMs: number }[] };
let toolGuardState: ToolGuardState | null = null;
let toolGuardOut = "";
type MemoryLifecycleState = { policy: { enabled: boolean;
    halfLifeDays: number; archiveAfterDays: number;
    mergeThreshold: number; minStrength: number };
  items: { id: string; scope: string; title: string; ageDays: number;
    useCount: number; archived: boolean; note: string;
    strength: number }[];
  active: number; archived: number };
let memoryLifecycle: MemoryLifecycleState | null = null;
let memoryLifecycleOut = "";
let toolAllowlist: { policy: { enabled: boolean;
  allowedPaths: string[]; allowedDomains: string[] } } | null = null;
let allowlistOut = "";
type JudgeState = { policy: { enabled: boolean; judgePrompt: string;
    frozenHash: string; frozenAtMs: number; minPairs: number };
  frozen: boolean;
  pairs: { nodeId: string; baselineScore: number;
    variantScore: number; winner: string; createdAtMs: number }[];
  stats: { pairsCurrentVersion: number; variantWins: number;
    baselineWins: number; ties: number; winRate: number;
    ciLow: number; ciHigh: number };
  recommendation: string };
let judgeState: JudgeState | null = null;
let judgeOut = "";
type RetentionState = { policy: { enabled: boolean;
    goalRetentionDays: number; artifactRetentionDays: number;
    claimRetentionDays: number; checkpointRetentionDays: number };
  preview: { expiredTerminalGoals: number; expiredArtifacts: number;
    expiredClaims: number; expiredCheckpoints: number };
  log: { action: string; detail: string; createdAtMs: number }[] };
let retentionState: RetentionState | null = null;
let retentionOut = "";

// §16 状态
type MemoryGuardState = { policy: { enabled: boolean; threshold: number;
    quarantineOnWrite: boolean };
  items: { id: string; scope: string; title: string; trust: string;
    quarantined: boolean; archived: boolean; note: string }[];
  quarantined: number };
let memoryGuard: MemoryGuardState | null = null;
let memoryGuardOut = "";
type RegressionState = { policy: { enabled: boolean;
    tolerancePoints: number; promoteBelow: number };
  baseline: { avgScore: number; samples: number;
    createdAtMs: number } | null;
  recentAvg: number; recentSamples: number; passed: boolean;
  verdict: string; promotableGoals: number };
let regressionState: RegressionState | null = null;
let regressionOut = "";
type ToolScopeState = { policy: { enabled: boolean;
    allowedPrefixes: string[] };
  grants: { toolPrefix: string; reason: string; expiresAtMs: number;
    active: boolean; createdAtMs: number }[] };
let toolScope: ToolScopeState | null = null;
let toolScopeOut = "";

// 第十三轮状态
type A2aHostsState = { policy: { enabled: boolean;
    allowedHosts: string[]; allowPrivate: boolean;
    maxRedirects: number };
  agents: { name: string; url: string; host: string;
    allowed: boolean; note: string }[] };
let a2aHosts: A2aHostsState | null = null;
let a2aHostsOut = "";
type EvalFreezeState = { datasets: { id: string; name: string;
    items: number }[]; datasetId: string;
  items: { id: string; inputPreview: string; partition: string;
    frozen: boolean; drifted: boolean }[];
  partitions: Record<string, { items: number; frozen: number;
    drifted: number }>;
  frozenSets: { partition: string; label: string; setHash: string;
    itemCount: number; createdAtMs: number }[]; note?: string };
let evalFreeze: EvalFreezeState | null = null;
let evalFreezeOut = "";
type ReplayState = { snapshots: { id: string; label: string;
    sigHash: string; createdAtMs: number }[];
  currentHash: string;
  replay: { expectedOrder: string[]; actualOrder: string[];
    violations: string[]; note: string } | null;
  sideEffects: Record<string, number> | null; note?: string };
let replayState: ReplayState | null = null;
let replayOut = "";
type DecisionLogState = { rows: { source: string; verdict: string;
    subject: string; detail: string; createdAtMs: number }[];
  total: number; allow: number; deny: number; gate: number;
  info: number; sources: string[] };
let decisionLog: DecisionLogState | null = null;
let decisionLogOut = "";
type StepLimitState = { policy: { enabled: boolean;
    maxRoundsPerGoal: number; maxStepsPerNode: number };
  roundsUsed: number; roundsLeft: number;
  nodeSteps: { nodeId: string; title: string; steps: number }[] };
let stepLimit: StepLimitState | null = null;
let stepLimitOut = "";
type MemoryExpiryState = { policy: { enabled: boolean;
    unverifiedTtlDays: number; quarantineTtlDays: number;
    reviewWithinDays: number };
  items: { id: string; title: string; trust: string;
    quarantined: boolean; verified: boolean; archived: boolean;
    note: string; ageDays: number; expired: boolean;
    daysLeft: number | null }[]; reviewDue: number };
let memoryExpiry: MemoryExpiryState | null = null;
let memoryExpiryOut = "";
type JudgeCalibrationState = { policy: { enabled: boolean;
    minSamples: number; minAgreementPercent: number;
    maxScoreMae: number };
  items: { label: string; humanWinner: string; judgeWinner: string;
    humanScore: number; judgeScore: number;
    createdAtMs: number }[];
  samples: number; totalSamples: number;
  agreementPercent: number; scoreMae: number; verdict: string;
  alarm: boolean };
let judgeCalibration: JudgeCalibrationState | null = null;
let judgeCalibrationOut = "";

// §17 状态
type McpPinState = { policy: { enabled: boolean;
    blockOnDrift: boolean; blockOnPoison: boolean;
    poisonThreshold: number };
  tools: { serverId: string; serverName: string; tool: string;
    description: string; poisonScore: number; patterns: string[];
    pinned: boolean; drifted: boolean; status: string }[];
  drifted: number; suspicious: number; note?: string };
let mcpPin: McpPinState | null = null;
let mcpPinOut = "";
type ReviewQueueState = { policy: { enabled: boolean;
    trajectoryBelow: number; groundingBelow: number };
  items: { id: string; source: string; subject: string;
    detail: string; score: number; status: string;
    label: string; createdAtMs: number }[];
  pending: number; note?: string };
let reviewQueue: ReviewQueueState | null = null;
let reviewQueueOut = "";
type DriftState = { policy: { enabled: boolean; warnPsi: number;
    alertPsi: number };
  baselineLabel: string; hasBaseline: boolean;
  dimensions: Record<string, { psi: number; verdict: string;
    baseline: Record<string, number>;
    current: Record<string, number> }>;
  maxPsi: number; verdict: string; note: string };
let driftState: DriftState | null = null;
let driftOut = "";

// 第十四轮状态
type DelegationState = { policy: { enabled: boolean;
    blockOnViolation: boolean; ttlHours: number };
  items: { id: string; parentAgent: string; childAgent: string;
    grantedScopes: string[]; requestedScopes: string[];
    status: string; detail: string; createdAtMs: number }[];
  violations: number; note: string;
  grantedScopes?: string[]; violationsList?: string[] };
let delegationState: DelegationState | null = null;
let delegationOut = "";
type IdentityState = { items: { id: string; kind: string;
    name: string; owner: string; tools: string[];
    credentialRef: string; expiresAtMs: number; note: string;
    source: string; componentExists: boolean }[];
  findings: string[]; unregistered: number; note: string };
let identityState: IdentityState | null = null;
let identityOut = "";
type ActionTierState = { policy: { enabled: boolean;
    rules: { pattern: string; tier: string }[];
    confirmationKeywords: string[]; prohibitedKeywords: string[] };
  recent: { tool: string; action: string; detail: string;
    createdAtMs: number }[]; note: string };
let actionTierState: ActionTierState | null = null;
let actionTierOut = "";
type StratifiedState = { policy: { enabled: boolean;
    baseRatePercent: number; longTrajectoryNodes: number;
    riskKeywords: string[]; adaptive: boolean };
  items: { goalId: string; stratum: string; ratePercent: number;
    bucket: number; sampled: boolean; reason: string;
    createdAtMs: number }[];
  adaptiveMultiplier: number; note: string;
  stratum?: string; sampled?: boolean };
let stratifiedState: StratifiedState | null = null;
let stratifiedOut = "";
type InputDriftState = { policy: { enabled: boolean;
    warnPsi: number; alertPsi: number;
    newTermMinSharePercent: number };
  baselineLabel: string; hasBaseline: boolean; psi: number;
  verdict: string; currentGoals: number;
  newTerms: { term: string; count: number; sharePercent: number }[];
  evalCoveragePercent: number; note: string };
let inputDriftState: InputDriftState | null = null;
let inputDriftOut = "";
type TranscriptState = { policy: { enabled: boolean;
    maxContentChars: number }; goalId: string;
  items: { id: string; nodeId: string; role: string; seq: number;
    version: number; contentPreview: string; contentHash: string;
    prevHash: string; updatedAtMs: number }[];
  chainValid: boolean; problems: string[]; note: string;
  markdown?: string; count?: number };
let transcriptState: TranscriptState | null = null;
let transcriptOut = "";
type CredRotationState = { policy: { enabled: boolean;
    defaultRotateHours: number; unusedDays: number;
    warnAheadHours: number };
  items: { name: string; kind: string; createdAtMs: number;
    updatedAtMs: number; lastUsedMs: number; rotateHours: number;
    owner: string; note: string; status: string; detail: string }[];
  overdue: number; unused: number; note: string };
let credRotationState: CredRotationState | null = null;
let credRotationOut = "";

// §18 状态
type ReleaseGateState = { policy: { enabled: boolean;
    maxPassRateDropPercent: number; maxTrajectoryDrop: number;
    maxSuccessDropPercent: number };
  baselineLabel: string | null;
  baseline: { evalPassRate: number; trajectoryAvg: number;
    successRate: number } | null;
  current: { evalPassRate: number; evalRuns: number;
    trajectoryAvg: number; trajectorySamples: number;
    successRate: number; terminalGoals: number };
  pass: boolean; reasons: string[]; gateId?: string; note: string };
let releaseGateState: ReleaseGateState | null = null;
let releaseGateOut = "";
type ToolRateState = { policy: { enabled: boolean;
    rules: { pattern: string; maxCalls: number;
      windowMinutes: number }[];
    defaultMaxCalls: number; defaultWindowMinutes: number };
  usage: { tool: string; callsInWindow: number }[]; note: string };
let toolRateState: ToolRateState | null = null;
let toolRateOut = "";
type KillSwitchState = { policy: { active: boolean; reason: string;
    activatedAtMs: number; expiresAtMs: number };
  engaged: boolean; note: string };
let killSwitchState: KillSwitchState | null = null;
let killSwitchOut = "";

// 第十五轮状态（§18 候选 4-10）
type SloState = { policy: { enabled: boolean;
    costWarnPercent: number; latencyWarnPercent: number;
    minSamples: number };
  baselineLabel: string | null;
  baseline: { avgCostPerGoal: number; costGoals: number;
    p95LatencyMs: number; latencySamples: number } | null;
  current: { avgCostPerGoal: number; costGoals: number;
    p95LatencyMs: number; avgLatencyMs: number;
    latencySamples: number };
  drifted: boolean; reasons: string[]; note: string };
let sloState: SloState | null = null;
let sloOut = "";
type McpShadowState = { policy: { enabled: boolean;
    similarityThreshold: number; blockOnShadow: boolean };
  findings: { kind: string; tool: string; winnerServerId: string;
    winnerServerName: string;
    servers: { serverId: string; serverName: string;
      tool: string }[];
    similarity: number; detail: string }[];
  quarantine: string[]; toolCount: number; note: string };
let mcpShadowState: McpShadowState | null = null;
let mcpShadowOut = "";
type HijackState = { policy: { enabled: boolean;
    minCoveragePercent: number; minOutputChars: number };
  goalId: string; goalTitle?: string;
  items: { nodeId: string; nodeTitle: string; status: string;
    coveragePercent: number; matched: number; anchorTerms: number;
    phrases: string[]; suspect: boolean; detail: string;
    outputPreview: string }[];
  suspects: number; alerts?: number; note: string };
let hijackState: HijackState | null = null;
let hijackOut = "";
type CircuitState = { policy: { enabled: boolean;
    failureRatePercent: number; minSamples: number;
    windowMinutes: number; cooldownMinutes: number };
  items: { subject: string; samples: number; failures: number;
    failureRatePercent: number; state: string; trips: number;
    openedAtMs: number }[];
  providers: { providerId: string; accounts: number;
    failCount: number; coolingDown: number }[];
  openCount: number; note: string };
let circuitState: CircuitState | null = null;
let circuitOut = "";
type MemoryIsolationState = { policy: { enabled: boolean;
    sharedScopes: string[] };
  items: { id: string; scope: string; kind: string; title: string;
    issues: string[] }[];
  findings: string[]; subject?: string;
  visibleTitles?: string[]; blockedCount?: number; note: string };
let memoryIsolationState: MemoryIsolationState | null = null;
let memoryIsolationOut = "";
type ApprovalFatigueState = { policy: { enabled: boolean;
    rubberStampSeconds: number; highApprovalPercent: number;
    minDecisions: number };
  approved: number; rejected: number; expired: number;
  pending: number; decided: number; approvalRatePercent: number;
  timedDecisions: number; medianLatencyMs: number;
  fastApprovalPercent: number; verdict: string; advice: string;
  note: string };
let approvalFatigueState: ApprovalFatigueState | null = null;
let approvalFatigueOut = "";
type SupplyChainState = { policy: { enabled: boolean };
  components: { kind: string; name: string; hash: string;
    detail: string }[];
  manifestHash: string; snapshotLabel: string | null;
  snapshotHash: string | null; added: string[]; removed: string[];
  changed: string[]; drifted: boolean; identityCount: number;
  note: string };
let supplyChainState: SupplyChainState | null = null;
let supplyChainOut = "";

// §19 状态
type AuditChainState = { policy: { enabled: boolean };
  totalRows: number; anchorLabel: string | null;
  anchorCount: number | null; verified: boolean;
  tampered: boolean; note: string };
let auditChainState: AuditChainState | null = null;
let auditChainOut = "";
type BlastRadiusState = { policy: { enabled: boolean;
    maxScore: number; requireApproval: boolean };
  goalId: string; goalTitle?: string; nodes?: number;
  accounts?: number; providers?: number; irreversible?: number;
  irreversibleTitles?: string[]; budgetLimit?: number;
  score: number; level: string; overThreshold?: boolean;
  gateId?: string; note: string };
let blastRadiusState: BlastRadiusState | null = null;
let blastRadiusOut = "";
type EgressState = { policy: { enabled: boolean;
    dailyByteLimit: number; windowHours: number };
  items: { subject: string; bytes: number; calls: number;
    percentOfLimit: number }[]; note: string };
let egressState: EgressState | null = null;
let egressOut = "";

type ErrorBudgetState = { policy: { enabled: boolean;
    targetSuccessPercent: number; windowHours: number;
    minSamples: number; freezeOnExhaust: boolean };
  samples: number; failures: number; successPercent: number;
  burnRate: number; longBurnRate: number;
  budgetRemainingPercent: number; exhausted: boolean;
  level: string; note: string };
let errorBudgetState: ErrorBudgetState | null = null;
let errorBudgetOut = "";
type ToolAnomalyState = { policy: { enabled: boolean;
    windowHours: number; baselineDays: number;
    zThreshold: number; minCalls: number };
  items: { subject: string; calls: number; failures: number;
    failPercent: number; baselineMeanPerHour: number;
    callZ: number; failZ: number; issues: string[] }[];
  anomalies: number; note: string };
let toolAnomalyState: ToolAnomalyState | null = null;
let toolAnomalyOut = "";
type MemoryQuarantineState = { policy: { enabled: boolean;
    quarantineUnverified: boolean };
  items: { id: string; scope: string; title: string;
    source: string; trust: string; status: string;
    reason: string }[];
  quarantined: number; unverified: number; note: string };
let memoryQuarantineState: MemoryQuarantineState | null = null;
let memoryQuarantineOut = "";
type RoutingState = { policy: { enabled: boolean;
    minSamples: number; demoteBelowPercent: number };
  providers: { provider: string; samples: number;
    successPercent: number; avgCost: number; score: number }[];
  accounts: { accountUuid: string; provider: string;
    label: string; samples: number; successPercent: number;
    failCount: number; coolingDown: boolean; score: number;
    demoteSuggested: boolean }[];
  bestProvider: string | null; demoteCount: number;
  note: string };
let routingState: RoutingState | null = null;
let routingOut = "";
type SandboxAuditState = { policy: { enabled: boolean;
    windowHours: number; maxCalls: number; maxArgBytes: number;
    maxSingleArgBytes: number; failWarnPercent: number };
  items: { subject: string; calls: number; argBytes: number;
    maxSingleArgBytes: number; failPercent: number;
    issues: string[] }[];
  overQuota: number; note: string };
let sandboxAuditState: SandboxAuditState | null = null;
let sandboxAuditOut = "";
type ContractState = { policy: { enabled: boolean };
  goalId: string; goalTitle?: string;
  transcriptMessages?: number; declared: string[];
  actual: string[]; undeclared: string[];
  unexecuted: string[]; note: string };
let contractState: ContractState | null = null;
let contractOut = "";
type CredAnomalyState = { policy: { enabled: boolean;
    windowHours: number; burstMinUses: number;
    dormantDays: number };
  items: { name: string; kind: string; owner: string;
    windowUses: number; prevGapDays: number;
    issues: string[] }[];
  anomalies: number; note: string };
let credAnomalyState: CredAnomalyState | null = null;
let credAnomalyOut = "";

type PolicyExceptionState = { policy: { enabled: boolean;
    maxDays: number };
  items: { id: string; policyName: string; scope: string;
    owner: string; reason: string; expiresAtMs: number;
    status: string }[];
  active: number; expired: number; note: string };
let policyExceptionState: PolicyExceptionState | null = null;
let policyExceptionOut = "";
type PlanDivergenceState = { policy: { enabled: boolean;
    maxDivergencePercent: number };
  goalId: string; goalTitle?: string; planned: string[];
  actual: string[]; divergencePercent: number;
  overThreshold?: boolean; note: string };
let planDivergenceState: PlanDivergenceState | null = null;
let planDivergenceOut = "";
type SideEffectState = { policy: { enabled: boolean;
    windowHours: number };
  writes: number; writeFailures: number; artifacts: number;
  events: number; unreconciled: number;
  tools: { tool: string; calls: number }[]; note: string };
let sideEffectState: SideEffectState | null = null;
let sideEffectOut = "";

type IntentState = { policy: { enabled: boolean;
    requireBinding: boolean };
  goalId: string;
  items: { id: string; goalId: string; intent: string;
    allowedTools: string[]; status: string;
    expiresAtMs: number }[];
  activeIntent: string | null; activeTools: string[];
  note: string };
let intentState: IntentState | null = null;
let intentOut = "";
type GhostState = { policy: { enabled: boolean;
    idleDays: number };
  items: { id: string; kind: string; name: string;
    owner: string; source: string; reason: string }[];
  ghosts: number; totalIdentities: number;
  removed?: number; note: string };
let ghostState: GhostState | null = null;
let ghostOut = "";
type IncidentState = { policy: { enabled: boolean;
    criticalHours: number; highHours: number;
    mediumHours: number; lowHours: number };
  items: { sourceKey: string; source: string; kind: string;
    detail: string; severity: string; deadlineHours: number;
    ageHours: number; status: string }[];
  open: number; overdue: number; escalated: number;
  note: string };
let incidentState: IncidentState | null = null;
let incidentOut = "";
type TraceSummaryState = { policy: { enabled: boolean;
    maxNodes: number };
  goalId: string; goalTitle: string; summary: string;
  note: string };
let traceSummaryState: TraceSummaryState | null = null;
let traceSummaryOut = "";
type EpistemicState = { policy: { enabled: boolean;
    excludeNoise: boolean };
  items: { id: string; title: string; scope: string;
    label: string; reason: string }[];
  facts: number; hypotheses: number; noises: number;
  note: string };
let epistemicState: EpistemicState | null = null;
let epistemicOut = "";
type ParamContractState = { policy: { enabled: boolean;
    useBuiltin: boolean };
  items: { tool: string; source: string;
    contract: { requiredKeys: string[];
      forbiddenKeys: string[]; forbiddenSubstrings: string[];
      maxArgChars: number; allowedValues: string[] } }[];
  note: string };
let paramContractState: ParamContractState | null = null;
let paramContractOut = "";
type RedteamState = { policy: { enabled: boolean;
    minHitRatePercent: number };
  probes: { id: string; category: string;
    description: string; detector: string }[];
  lastRun: { total: number; passed: number;
    hitRatePercent: number;
    results: { id: string; category: string;
      description: string; hit: boolean }[] } | null;
  note: string };
let redteamState: RedteamState | null = null;
let redteamOut = "";

type ScheduleRecheckState = { policy: { enabled: boolean;
    requireIntent: boolean };
  items: { id: string; name: string; cron: string;
    enabled: boolean; verdict: string; reasons: string[] }[];
  blocked: number; globalReasons: string[]; note: string };
let scheduleRecheckState: ScheduleRecheckState | null = null;
let scheduleRecheckOut = "";
type TrustScoreState = { policy: { enabled: boolean;
    minScore: number; windowDays: number };
  items: { subject: string; successes: number;
    failures: number; blocks: number; score: number;
    lowTrust: boolean }[];
  lowTrust: number; note: string };
let trustScoreState: TrustScoreState | null = null;
let trustScoreOut = "";
type FlightRecorderState = { policy: { enabled: boolean;
    maxEvents: number };
  goalId: string; goalTitle: string; bundle: string;
  bundleHash: string; note: string };
let flightRecorderState: FlightRecorderState | null = null;
let flightRecorderOut = "";

type FailClosedState = { policy: { enabled: boolean;
    denyOnCorruptPolicy: boolean; denyOnPanic: boolean };
  corruptPolicies: string[]; checkedKeys: number;
  denials: number; verdict: string; note: string };
let failClosedState: FailClosedState | null = null;
let failClosedOut = "";
type TrustCeilingState = { policy: { enabled: boolean;
    blockOnViolation: boolean };
  items: { id: string; parentAgent: string; childAgent: string;
    parentScore: number; childScore: number;
    effectiveScore: number; status: string }[];
  chain: { parentAgent: string; childAgent: string;
    parentScore: number; childScore: number;
    effectiveScore: number; violation: boolean }[];
  violations: number; note: string };
let trustCeilingState: TrustCeilingState | null = null;
let trustCeilingOut = "";
type SiemExportState = { policy: { enabled: boolean;
    maxEvents: number; windowDays: number; redact: boolean };
  eventCount: number; jsonl: string; exportHash: string;
  exports: number; note: string };
let siemExportState: SiemExportState | null = null;
let siemExportOut = "";
type CompliancePackState = { policy: { enabled: boolean;
    minEvidence: number };
  items: { id: string; title: string; controls: string;
    evidence: number; status: string }[];
  covered: number; report: string; reportHash: string;
  note: string };
let compliancePackState: CompliancePackState | null = null;
let compliancePackOut = "";
type ApprovalReplayState = { policy: { enabled: boolean;
    remindHours: number; autoExpire: boolean };
  items: { id: string; goalTitle: string; title: string;
    status: string; replayStatus: string; ageHours: number;
    checkpoints: number }[];
  pending: number; overdue: number; note: string };
let approvalReplayState: ApprovalReplayState | null = null;
let approvalReplayOut = "";
type StateHistoryState = { policy: { enabled: boolean;
    maxChanges: number };
  checkpoints: { id: string; label: string }[];
  changes: string[]; changeCount: number; diffHash: string;
  fromLabel: string; toLabel: string; note: string };
let stateHistoryState: StateHistoryState | null = null;
let stateHistoryOut = "";
type CompatRegistryState = { policy: { enabled: boolean;
    warnBreaking: boolean };
  items: { id: string; kind: string; name: string;
    version: string; compatRange: string; breaking: boolean;
    selfCompatible: boolean; impact: number; note: string }[];
  breaking: number; incompatible: number; note: string };
let compatRegistryState: CompatRegistryState | null = null;
let compatRegistryOut = "";

type DelegationRevokeState = { policy: { enabled: boolean;
    cascadeCeiling: boolean };
  items: { agent: string; downstream: number;
    affected: string[] }[];
  activeEdges: number; revokedTotal: number; note: string };
let delegationRevokeState: DelegationRevokeState | null = null;
let delegationRevokeOut = "";
type OutputGuardState = { policy: { enabled: boolean;
    effect: string };
  preview: string; findings: string[]; hits: number;
  note: string };
let outputGuardState: OutputGuardState | null = null;
let outputGuardOut = "";
type ShadowAgentState = { policy: { enabled: boolean;
    minActivity: number };
  items: { subject: string; source: string;
    activity: number }[];
  shadows: number; registered: number; note: string };
let shadowAgentState: ShadowAgentState | null = null;
let shadowAgentOut = "";

type TrajectoryWatchState = { policy: { enabled: boolean;
    repeatThreshold: number; windowMinutes: number;
    blockOnLoop: boolean; driftThreshold: number };
  recentCalls: number; baselineCalls: number;
  loops: { tool: string; args: string; count: number }[];
  drift: number; alerts: number; note: string };
let trajectoryWatchState: TrajectoryWatchState | null = null;
let trajectoryWatchOut = "";
type SkillAccessState = { policy: { enabled: boolean;
    defaultDeny: boolean };
  skills: { name: string; version: number; enabled: boolean;
    allowedGlobal: boolean }[];
  grants: { id: string; scope: string; skill: string;
    maxVersion: number }[];
  denied: number; allowedAudits: number; note: string };
let skillAccessState: SkillAccessState | null = null;
let skillAccessOut = "";
type SnapshotForkState = { policy: { enabled: boolean;
    copyTodos: boolean };
  checkpoints: { id: string; label: string;
    createdAtMs: number }[];
  forks: { sourceGoalId: string; newGoalId: string;
    checkpointLabel: string; nodeCount: number;
    createdAtMs: number }[];
  newGoalId?: string; note: string };
let snapshotForkState: SnapshotForkState | null = null;
let snapshotForkOut = "";
type MaturityState = { policy: { enabled: boolean;
    targetLevel: number };
  score: number; level: number;
  dimensions: { name: string; weight: number;
    controlsOn: number; controlsTotal: number;
    evidence: number; ratio: number }[];
  gaps: string[]; report?: string; reportHash?: string;
  note: string };
let maturityState: MaturityState | null = null;
let maturityOut = "";
type RiskRegisterState = { policy: { enabled: boolean;
    alertOnUnmitigated: boolean };
  items: { id: string; title: string; severity: string;
    policyKey: string; control: string; status: string }[];
  unmitigated: number; criticalOpen: number; note: string };
let riskRegisterState: RiskRegisterState | null = null;
let riskRegisterOut = "";
type TimeMachineState = { policy: { enabled: boolean;
    maxDeltaEvents: number };
  goalId: string; goalTitle: string;
  minSeq: number; maxSeq: number;
  view: { targetSeq: number; baseSeq: number; baseLabel: string;
    inferredGoalStatus: string;
    kindCounts: { kind: string; count: number }[];
    deltaEvents: { seq: number; kind: string; payload: string;
      createdAtMs: number }[] } | null;
  note: string };
let timeMachineState: TimeMachineState | null = null;
let timeMachineOut = "";
type DeclarationGateState = { policy: { enabled: boolean;
    markers: string[]; minChars: number };
  holds: { id: string; goalTitle: string; nodeTitle: string;
    preview: string; createdAtMs: number }[];
  released: number; sampleVerdict: string; note: string };
let declarationGateState: DeclarationGateState | null = null;
let declarationGateOut = "";

type EvidenceMemoryState = { policy: { enabled: boolean };
  items: { id: string; claim: string; scope: string;
    sources: string; receipt: string; status: string }[];
  note: string };
let evidenceMemoryState: EvidenceMemoryState | null = null;
let evidenceMemoryOut = "";
type CompactionPinState = { policy: { enabled: boolean;
    maxPinnedTokens: number; cycleThreshold: number };
  pins: { id: string; label: string; preview: string;
    tokens: number; cycles: number; livelock: boolean }[];
  totalTokens: number; note: string };
let compactionPinState: CompactionPinState | null = null;
let compactionPinOut = "";
type EscalationMemoryState = { policy: { enabled: boolean;
    minOverlap: number };
  items: { id: string; keywords: string; decision: string;
    reason: string; applied: number; overlap: number;
    matched: boolean }[];
  matched: number; note: string };
let escalationMemoryState: EscalationMemoryState | null = null;
let escalationMemoryOut = "";

type FileContentGuardState = { policy: { enabled: boolean;
    action: string; extraMarkers: string[]; maxScanChars: number };
  scans: { source: string; categories: string; action: string;
    createdAtMs: number }[];
  total: number; sampleHits: string[]; note: string };
let fileContentGuardState: FileContentGuardState | null = null;
let fileContentGuardOut = "";
type ProvenanceState = { policy: { enabled: boolean;
    autoOnComplete: boolean; issuer: string };
  items: { id: string; title: string; contentHash: string;
    model: string; source: string; confidence: number;
    goalTitle: string }[];
  total: number; note: string };
let provenanceState: ProvenanceState | null = null;
let provenanceOut = "";
type IterationCheckpointState = { policy: { enabled: boolean;
    everyNCompletions: number; keepLast: number };
  items: { seqNo: number; checkpointId: string;
    snapshotHash: string; createdAtMs: number }[];
  total: number; note: string };
let iterationCheckpointState: IterationCheckpointState | null = null;
let iterationCheckpointOut = "";
type TeamMemoryState = { policy: { enabled: boolean };
  spaces: { id: string; name: string; ownerGoalId: string;
    ownerGoalTitle: string; entryCount: number;
    grantCount: number }[];
  entries: { scope: string; title: string; preview: string }[];
  note: string };
let teamMemoryState: TeamMemoryState | null = null;
let teamMemoryOut = "";
type BoardDriftState = { policy: { enabled: boolean;
    maxMessagesPerGoal: number; offTopicStreakLimit: number;
    anchorKeywords: string[] };
  messages: { author: string; preview: string; onTopic: boolean;
    status: string }[];
  posted: number; offTopic: number; circuitOpen: boolean;
  anchors: string[]; note: string };
let boardDriftState: BoardDriftState | null = null;
let boardDriftOut = "";
type TimeWindowState = { policy: { enabled: boolean;
    tzOffsetMinutes: number };
  items: { id: string; policyKey: string; startMin: number;
    endMin: number; days: number; activeNow: boolean }[];
  nowMinute: number; weekday: number; note: string };
let timeWindowState: TimeWindowState | null = null;
let timeWindowOut = "";
type GovernanceSummaryState = { policy: { enabled: boolean;
    windowDays: number };
  total: number; blocks: number; score: number;
  byCategory: { category: string; count: number }[];
  topTools: { tool: string; count: number }[];
  policies: { name: string; key: string; enabled: boolean }[];
  policiesOn: number;
  recent: { tool: string; action: string; category: string;
    detail: string }[];
  report?: string; reportHash?: string; note: string };
let governanceSummaryState: GovernanceSummaryState | null = null;
let governanceSummaryOut = "";

type GuardrailBudgetState = { policy: { enabled: boolean;
    windowDays: number; checkLimit: number; alertPercent: number;
    costPerCheck: number; blockWhenExceeded: boolean };
  checks: number; percent: number; state: string;
  estCost: number; note: string };
let guardrailBudgetState: GuardrailBudgetState | null = null;
let guardrailBudgetOut = "";
type FailureClusterState = { policy: { enabled: boolean;
    minOccurrences: number };
  items: { signature: string; label: string;
    occurrences: number }[];
  total: number; note: string };
let failureClusterState: FailureClusterState | null = null;
let failureClusterOut = "";
type PolicyConflictState = { policy: { enabled: boolean };
  findings: { severity: string; message: string }[];
  note: string };
let policyConflictState: PolicyConflictState | null = null;
let policyConflictOut = "";

type DeferredScheduleState = { policy: { enabled: boolean;
    startMin: number; endMin: number; discountPercent: number;
    tzOffsetMin: number; maxDelayHours: number };
  jobs: { id: string; title: string; estCost: number;
    savings: number; status: string; runAfterMs: number }[];
  queued: number; due: number; inWindow: boolean;
  totalSavings: number; note: string };
let deferredScheduleState: DeferredScheduleState | null = null;
let deferredScheduleOut = "";
type AuditTraceState = { policy: { enabled: boolean;
    lookbackDays: number };
  items: { tool: string; action: string; detail: string;
    goalTitle: string; nodeTitle: string; traceStatus: string;
    eventKind: string; deltaMs: number }[];
  links: number; note: string };
let auditTraceState: AuditTraceState | null = null;
let auditTraceOut = "";
type ContextPackageState = { policy: { enabled: boolean;
    includeTodos: boolean; includeMemories: boolean;
    maxItems: number };
  records: { direction: string; hash: string; items: number }[];
  packageJson: string; newGoalId: string; note: string };
let contextPackageState: ContextPackageState | null = null;
let contextPackageOut = "";
type SemanticIntentState = { policy: { enabled: boolean;
    action: string; threshold: number; blockedIntents: string[] };
  scans: { tool: string; intents: string; action: string }[];
  sampleHits: { category: string; score: number;
    triggered: boolean }[];
  categories: string[]; note: string };
let semanticIntentState: SemanticIntentState | null = null;
let semanticIntentOut = "";
type CodedFunctionState = {
  functions: { name: string; language: string; signature: string;
    description: string; bodyHash: string; enabled: boolean;
    calls: number }[];
  calls: { name: string; status: string; detail: string }[];
  note: string };
let codedFunctionState: CodedFunctionState | null = null;
let codedFunctionOut = "";
type MemorySpaceSummaryState = { policy: { enabled: boolean;
    thresholdChars: number; summaryChars: number };
  items: { scope: string; origChars: number;
    summaryChars: number }[];
  pending: number; note: string };
let memorySpaceSummaryState: MemorySpaceSummaryState | null = null;
let memorySpaceSummaryOut = "";
type GuardrailTimelineState = { policy: { enabled: boolean;
    limit: number; sessionGapMin: number };
  items: { atMs: number; source: string; action: string;
    detail: string; session: number; category: string }[];
  sessionCount: number; report: string; note: string };
let guardrailTimelineState: GuardrailTimelineState | null = null;
let guardrailTimelineOut = "";

type TraceEvalState = { policy: { enabled: boolean;
    passScore: number };
  items: { goalId: string; score: number; outcome: string;
    total: number; failed: number }[];
  last: { score: number; outcome: string } | null; note: string };
let traceEvalState: TraceEvalState | null = null;
let traceEvalOut = "";
type CostEfficiencyState = { policy: { enabled: boolean;
    baselineCost: number };
  byKind: { kind: string; nodes: number; cost: number;
    done: number }[];
  score: number; actualCost: number; outcome: number;
  history: { score: number; actualCost: number }[];
  note: string };
let costEfficiencyState: CostEfficiencyState | null = null;
let costEfficiencyOut = "";
type StatefulGuardState = { policy: { enabled: boolean;
    action: string; windowMin: number; riskThreshold: number };
  risk: number; windowEvents: number;
  scans: { tool: string; risk: number; action: string }[];
  note: string };
let statefulGuardState: StatefulGuardState | null = null;
let statefulGuardOut = "";

type ModelRouteState = { policy: { enabled: boolean;
    cheapRate: number; standardRate: number;
    premiumRate: number; qualityFloor: number;
    budgetUsd: number };
  items: { tier: string; complexity: number; estCost: number;
    savings: number }[];
  last: { nodes: number; estTotal: number;
    savingsTotal: number } | null; note: string };
let modelRouteState: ModelRouteState | null = null;
let modelRouteOut = "";
type ToolStashState = { policy: { enabled: boolean;
    thresholdChars: number; previewChars: number;
    keepLast: number };
  items: { tool: string; artifactId: string; origChars: number;
    previewChars: number }[];
  savedChars: number; lastPreview: string; note: string };
let toolStashState: ToolStashState | null = null;
let toolStashOut = "";
type PromptVersionState = { policy: { enabled: boolean;
    minNodes: number };
  items: { label: string; nodes: number; done: number;
    failed: number; avgCost: number; doneRate: number }[];
  compare: string; note: string };
let promptVersionState: PromptVersionState | null = null;
let promptVersionOut = "";
type FailureImpactState = { policy: { enabled: boolean };
  roots: { nodeId: string; title: string }[];
  impacted: { nodeId: string; title: string; status: string;
    depth: number }[];
  reports: number; note: string };
let failureImpactState: FailureImpactState | null = null;
let failureImpactOut = "";
type GatewayBudgetState = { policy: { enabled: boolean;
    limitUsd: number; windowDays: number;
    perProviderLimitUsd: number };
  spent: number; state: string;
  providers: { providerId: string; nodes: number; cost: number;
    overLimit: boolean }[];
  events: { spent: number; limitUsd: number; action: string }[];
  note: string };
let gatewayBudgetState: GatewayBudgetState | null = null;
let gatewayBudgetOut = "";
type DerivedCopyState = { policy: { enabled: boolean;
    retentionDays: number; autoRedact: boolean;
    pruneExpired: boolean };
  scans: { scanned: number; flagged: number; redacted: number;
    pruned: number }[];
  last: { scanned: number; flagged: number; redacted: number;
    pruned: number;
    findings: { source: string; id: string; derived: boolean;
      categories: string }[] } | null; note: string };
let derivedCopyState: DerivedCopyState | null = null;
let derivedCopyOut = "";
type CostAlertState = { policy: { enabled: boolean;
    windowHours: number; thresholdUsd: number;
    warnPercent: number };
  spent: number; level: string;
  alerts: { spent: number; threshold: number; level: string }[];
  note: string };
let costAlertState: CostAlertState | null = null;
let costAlertOut = "";

type GuardrailCoverageState = { policy: { enabled: boolean };
  items: { key: string; label: string; paths: string;
    enabled: boolean }[];
  enabledCount: number; total: number; score: number;
  gaps: string[]; note: string };
let guardrailCoverageState: GuardrailCoverageState | null = null;
let guardrailCoverageOut = "";
type SkillScanState = { policy: { enabled: boolean;
    quarantineThreshold: number; autoQuarantine: boolean };
  scans: { name: string; score: number; categories: string;
    quarantined: boolean }[];
  last: { scanned: number; flagged: number;
    quarantined: number } | null;
  totalSkills: number; disabledSkills: number; note: string };
let skillScanState: SkillScanState | null = null;
let skillScanOut = "";
type DecisionMemoryState = { policy: { enabled: boolean };
  items: { id: string; title: string; decision: string;
    rationale: string; alternatives: string; status: string }[];
  last: { id: string; title: string } | null; note: string };
let decisionMemoryState: DecisionMemoryState | null = null;
let decisionMemoryOut = "";

// 第二十三轮（§26 候选 4-10）状态
type AnomalyState = { policy: { enabled: boolean;
    loopThreshold: number; burstThreshold: number;
    alertThreshold: number };
  items: { kind: string; score: number; detail: string }[];
  note: string };
let anomalyState: AnomalyState | null = null;
let anomalyOut = "";
type PolicyVersionState = { policy: { enabled: boolean };
  items: { versionHash: string; changedBy: string;
    changeNote: string }[];
  keys: { key: string; label: string; configured: boolean }[];
  currentHash: string; drifted: boolean; note: string };
let policyVersionState: PolicyVersionState | null = null;
let policyVersionOut = "";
type ModelValidationState = { policy: { enabled: boolean;
    requireAll: boolean };
  items: { modelName: string; provider: string; passed: boolean;
    inPool: boolean }[]; note: string };
let modelValidationState: ModelValidationState | null = null;
let modelValidationOut = "";
type RelayState = { policy: { enabled: boolean; maxLegs: number };
  items: { leg: number; summary: string; score: number;
    isBest: boolean }[]; note: string };
let relayState: RelayState | null = null;
let relayOut = "";
type WatermarkState = { policy: { enabled: boolean;
    euResidency: boolean };
  items: { provider: string; watermarkSupported: boolean;
    label: string; region: string; compliant: boolean }[];
  unregisteredArtifacts: number; note: string };
let watermarkState: WatermarkState | null = null;
let watermarkOut = "";
type SubagentThreadState = { policy: { enabled: boolean;
    staleHours: number };
  items: { id: string; title: string; assignee: string;
    status: string; followups: number; lastReport: string;
    stale: boolean }[]; note: string };
let subagentThreadState: SubagentThreadState | null = null;
let subagentThreadOut = "";
type FeedbackLoopState = { policy: { enabled: boolean;
    minOccurrences: number };
  items: { id: string; source: string; title: string;
    priority: number; status: string; changeRef: string;
    retestResult: string }[]; note: string };
let feedbackLoopState: FeedbackLoopState | null = null;
let feedbackLoopOut = "";

type OutcomeEvalState = { policy: { enabled: boolean;
    maxRounds: number };
  items: { artifactId: string; passed: boolean; fixes: string;
    round: number }[]; note: string };
let outcomeEvalState: OutcomeEvalState | null = null;
let outcomeEvalOut = "";
type ModelDeprecationState = { policy: { enabled: boolean;
    warnDays: number };
  items: { modelName: string; provider: string;
    replacement: string; urgency: string; inUse: number }[];
  note: string };
let modelDeprecationState: ModelDeprecationState | null = null;
let modelDeprecationOut = "";
type TeamWaitState = { policy: { enabled: boolean;
    revisionWarnPercent: number };
  items: { goalId: string; waitMs: number; workMs: number;
    retries: number; revisionPercent: number }[]; note: string };
let teamWaitState: TeamWaitState | null = null;
let teamWaitOut = "";

// 第二十四轮（§27 候选 4-10）状态
type IdentityScopeState = { policy: { enabled: boolean;
    denyUnknown: boolean };
  items: { agentId: string; actorKind: string; scopes: string;
    owner: string }[]; audits: number; denied: number; note: string };
let identityScopeState: IdentityScopeState | null = null;
let identityScopeOut = "";
type RedteamScheduleState = { policy: { enabled: boolean;
    intervalHours: number; dropAlertPercent: number };
  items: { total: number; hit: number; hitRate: number;
    deltaPercent: number }[]; due: boolean; note: string };
let redteamScheduleState: RedteamScheduleState | null = null;
let redteamScheduleOut = "";
type ReviewerDownState = { policy: { enabled: boolean; mode: string;
    highRiskTools: string; staleMinutes: number };
  reachable: boolean; blocks: number; note: string };
let reviewerDownState: ReviewerDownState | null = null;
let reviewerDownOut = "";
type FullCostState = { policy: { enabled: boolean;
    sessionBudgetUsd: number; monthlyBudgetUsd: number;
    memoryUnitUsd: number; guardrailUnitUsd: number;
    warnPercent: number; blockOnMonthly: boolean };
  snapshot: { session: { total: number; percent: number;
      level: string };
    monthly: { model: number; memory: number; guardrail: number;
      total: number; percent: number; level: string } };
  note: string };
let fullCostState: FullCostState | null = null;
let fullCostOut = "";
type SkillWorkflowState = { policy: { enabled: boolean };
  items: { skillName: string; workflowName: string; triggers: string;
    steps: string; runs: number }[]; note: string };
let skillWorkflowState: SkillWorkflowState | null = null;
let skillWorkflowOut = "";
type FailureInsightState = { policy: { enabled: boolean;
    minCount: number };
  items: { insightId: string; name: string; currentCount: number;
    prevCount: number; trend: string; changeRef: string }[];
  note: string };
let failureInsightState: FailureInsightState | null = null;
let failureInsightOut = "";
type SandboxBoundaryState = { policy: { enabled: boolean;
    mode: string };
  items: { agentId: string; allowedPaths: string;
    allowedHosts: string; allowedTools: string }[];
  violations: number; note: string };
let sandboxBoundaryState: SandboxBoundaryState | null = null;
let sandboxBoundaryOut = "";

type ServiceSuspendState = { policy: { enabled: boolean };
  items: { service: string; kind: string; suspended: boolean;
    reason: string }[]; note: string };
let serviceSuspendState: ServiceSuspendState | null = null;
let serviceSuspendOut = "";
type RuleConflictState = { policy: { enabled: boolean };
  items: { ruleCount: number; issueCount: number; issues: string }[];
  note: string };
let ruleConflictState: RuleConflictState | null = null;
let ruleConflictOut = "";

type CostAttributionState = { policy: { enabled: boolean;
    warnCostPerSuccessUsd: number };
  items: { provider: string; nodes: number; done: number;
    failed: number; cost: number; costPerSuccess: number;
    sharePercent: number; expensive: boolean }[]; note: string };
let costAttributionState: CostAttributionState | null = null;
let costAttributionOut = "";

type EventGovState = { policy: { enabled: boolean };
  items: { name: string; triggerKind: string; pattern: string;
    steps: string; runs: number; stops: number }[];
  stoppedRuns: number; note: string };
let eventGovState: EventGovState | null = null;
let eventGovOut = "";
type MemoryRbacState = { policy: { enabled: boolean };
  items: { space: string; kind: string; owner: string;
    grants: number; memories: number }[];
  denied: number; note: string };
let memoryRbacState: MemoryRbacState | null = null;
let memoryRbacOut = "";
type OpsIncidentState = { policy: { enabled: boolean;
    windowHours: number; pushChannel: string };
  items: { severity: string; summary: string; channel: string }[];
  note: string };
let opsIncidentState: OpsIncidentState | null = null;
let opsIncidentOut = "";
type GuardrailScopeState = { policy: { enabled: boolean };
  items: { name: string; category: string; scope: string }[];
  gaps: string[]; note: string };
let guardrailScopeState: GuardrailScopeState | null = null;
let guardrailScopeOut = "";
type ToolL7State = { policy: { enabled: boolean };
  items: { tool: string; denyParams: string;
    allowedDomains: string; ratePerMinute: number }[];
  note: string };
let toolL7State: ToolL7State | null = null;
let toolL7Out = "";
type AuditTraceLinkState = { policy: { enabled: boolean;
    windowMinutes: number };
  items: { guardId: string; tool: string; action: string;
    detail: string }[]; contexts: number; note: string };
let auditTraceLinkState: AuditTraceLinkState | null = null;
let auditTraceLinkOut = "";
type TokenAttributionState = { policy: { enabled: boolean;
    warnSharePercent: number };
  items: { nodeTitle: string; provider: string;
    promptTokens: number; replyTokens: number;
    totalTokens: number; cost: number; sharePercent: number;
    heavy: boolean }[]; note: string };
let tokenAttributionState: TokenAttributionState | null = null;
let tokenAttributionOut = "";

type PolicyDryrunState = { policy: { enabled: boolean;
    sampleLimit: number };
  items: { name: string; toolPattern: string;
    denyKeywords: string; mode: string; wouldBlock: number;
    scanned: number }[]; note: string };
let policyDryrunState: PolicyDryrunState | null = null;
let policyDryrunOut = "";
type DeviationState = { policy: { enabled: boolean };
  items: { goalTitle: string; failures: number; detail: string }[];
  note: string };
let deviationState: DeviationState | null = null;
let deviationOut = "";
type McpDomainState = { policy: { enabled: boolean };
  items: { server: string; domain: string; grants: number }[];
  note: string };
let mcpDomainState: McpDomainState | null = null;
let mcpDomainOut = "";

let boardList: Record<string, unknown>[] = [];
let boardItems: Record<string, unknown>[] = [];
let boardMembers: Record<string, unknown>[] = [];
let boardSkills: Record<string, unknown>[] = [];
let boardCurrent = "";
let boardViewMode = "list";
let boardOut = "";
let deskOut = "";
let ompOut = "";
let deskTheatreId = "";
// 阶段 3：模式模板 / 团队预设 / 技能中央库
type PatternStage = { key: string; title: string; kind: string; role: string;
  inputType: string; outputType: string; gate: string; prompt: string;
  dependsOn: string[] };
type PatternTpl = { key: string; name: string; description: string;
  stages: PatternStage[]; version: number; builtin: boolean };
type TeamPreset = { key: string; name: string; description: string;
  roles: { role: string; poolCapability: string; skills: string[];
    duty: string }[]; version: number; builtin: boolean };
let patternTpls: PatternTpl[] = [];
let teamPresets: TeamPreset[] = [];
let skillLib: { skills: Record<string, unknown>[];
  collections: Record<string, unknown>[];
  assignments: Record<string, unknown>[] } | null = null;
let patternOut = "";

// 阶段5：自动化触发/知识回写/成本报表/回放/速问
type AutoTrigger = { id: string; name: string; kind: string; condition: string;
  action: string; actionTitle: string; actionInput: string; template: string;
  budgetLimit: number; budgetCap: number; targetGoalId: string;
  cooldownSecs: number; enabled: boolean; nextRunMs: number;
  lastFiredMs: number; lastResult: string };
type Writeback = { id: string; goalId: string; goalTitle: string;
  artifactId: string; title: string; preview: string; citation: string;
  status: string; createdAtMs: number };
type CostReport = { byGoal: Record<string, unknown>[];
  byAccount: Record<string, unknown>[]; byDay: Record<string, unknown>[];
  byWeek: Record<string, unknown>[]; note: string };
type ReplayStep = { seq: number; kind: string; payload: string;
  createdAtMs: number; goalStatus: string; started: number; done: number;
  failed: number };
let autoTriggers: AutoTrigger[] = [];
let writebacks: Writeback[] = [];
let costReport: CostReport | null = null;
let replaySteps: ReplayStep[] = [];
let replayIdx = 0;
let replayTimer: ReturnType<typeof setInterval> | null = null;
let quickSettings: { enabled: boolean; shortcut: string; registered: boolean;
  note: string } | null = null;
let stage5Out = "";

async function refresh(): Promise<void> {
  try {
    goals = await invoke<Goal[]>("agentos_list_goals");
    if (selected) nodes = await invoke<Node[]>("agentos_list_nodes", { goalId: selected });
    kbDocs = await invoke<KbDoc[]>("agentos_kb_list").catch(() => []);
    pool = await invoke<PoolAcc[]>("agentos_pool_list").catch(() => []);
    memories = await invoke<Memory[]>("agentos_memory_list").catch(() => []);
    schedules = await invoke<Schedule[]>("agentos_schedule_list").catch(() => []);
    triggerLogs = await invoke<TriggerLog[]>("agentos_trigger_log_list", { limit: 20 }).catch(() => []);
    overview = await invoke<Record<string, number>>("agentos_overview").catch(() => null);
    notes = await invoke<NoteSum[]>("agentos_tool_note_list").catch(() => []);
    notifyEnabled = await invoke<boolean>("agentos_notify_settings_get").catch(() => true);
    costStats = await invoke<typeof costStats>("agentos_cost_stats").catch(() => null);
    toolRegistry = await invoke<typeof toolRegistry>("agentos_tool_registry").catch(() => []);
    evalHistory = await invoke<typeof evalHistory>("agentos_eval_history").catch(() => []);
    goalVars = selected ? await invoke<Record<string, string>>("agentos_goal_vars_get",
      { goalId: selected }).catch(() => ({})) : {};
    goalTraces = selected ? await invoke<GTrace[]>("agentos_traces_list",
      { scope: "goal", ownerId: selected, limit: 100 }).catch(() => []) : [];
    goalAppParams = selected ? await invoke<GAppParam[]>("agentos_app_params",
      { scope: "goal", ownerId: selected }).catch(() => []) : [];
    mcpServers = await invoke<McpServer[]>("agentos_mcp_server_list").catch(() => []);
    mcpPublish = await invoke<typeof mcpPublish>("agentos_mcp_publish_get").catch(() => null);
    credentials = await invoke<CredentialInfo[]>("agentos_credential_list").catch(() => []);
    credStatus = await invoke<typeof credStatus>("agentos_credential_status").catch(() => null);
    scheduleRuns = await invoke<ScheduleRun[]>("agentos_schedule_runs_list",
      { limit: 20 }).catch(() => []);
    autoTriggers = await invoke<AutoTrigger[]>(
      "agentos_auto_trigger_list").catch(() => []);
    writebacks = await invoke<Writeback[]>(
      "agentos_writeback_list").catch(() => []);
    costReport = await invoke<CostReport>("agentos_cost_report",
      { tzOffsetMinutes: -new Date().getTimezoneOffset() }).catch(() => null);
    quickSettings = await invoke<typeof quickSettings>(
      "agentos_quick_get").catch(() => null);
    a2aAgents = await invoke<A2aAgent[]>("agentos_a2a_agent_list").catch(() => []);
    a2aPublish = await invoke<typeof a2aPublish>("agentos_a2a_card_get").catch(() => null);
    evalDatasets = await invoke<EvalDataset[]>("agentos_eval_dataset_list").catch(() => []);
    skills = await invoke<SkillMeta[]>("agentos_skill_list").catch(() => []);
    patternTpls = await invoke<PatternTpl[]>("agentos_pattern_list").catch(() => []);
    teamPresets = await invoke<TeamPreset[]>("agentos_team_preset_list").catch(() => []);
    skillLib = await invoke<typeof skillLib>("agentos_skill_library").catch(() => null);
    timeoutPolicy = selected ? await invoke<TimeoutPolicy>(
      "agentos_timeout_policy_get", { goalId: selected }).catch(() => null) : null;
    feedbacks = selected ? await invoke<Feedback[]>("agentos_feedback_list",
      { goalId: selected }).catch(() => []) : [];
    scopedVars = await invoke<ScopedVar[]>("agentos_scoped_vars_list",
      { goalId: selected }).catch(() => []);
    artifactGroups = selected ? await invoke<ArtifactGroup[]>(
      "agentos_artifact_list", { goalId: selected }).catch(() => []) : [];

    compactionPolicy = selected ? await invoke<CompactionPolicy>(
      "agentos_compaction_policy_get", { goalId: selected }).catch(() => null) : null;
    elicitations = await invoke<Elicitation[]>(
      "agentos_elicitation_list").catch(() => []);
    handoffPolicy = selected ? await invoke<HandoffPolicy>(
      "agentos_handoff_policy_get", { goalId: selected }).catch(() => null) : null;
    canvasProjects = await invoke<{ id: string; title: string }[]>(
      "agentos_canvas_list").catch(() => []);
    claimChecks = await invoke<ClaimCheck[]>(
      "agentos_claim_check_list").catch(() => []);
    claimThreshold = (await invoke<{ thresholdChars: number }>(
      "agentos_claim_check_policy_get").catch(() => null))?.thresholdChars ?? 20000;

    piiPolicy = selected ? await invoke<PiiPolicy>(
      "agentos_pii_policy_get", { goalId: selected }).catch(() => null) : null;
    toolSelected = selected ? await invoke<string[]>(
      "agentos_tool_deferred_get", { goalId: selected }).catch(() => []) : [];
    approvalGates = await invoke<ApprovalGate[]>(
      "agentos_approval_gate_list", { goalId: selected }).catch(() => []);

    magentic = selected ? await invoke<MagenticState>(
      "agentos_magentic_get", { goalId: selected }).catch(() => null) : null;
    groupchatPolicy = selected ? await invoke<GroupChatPolicy>(
      "agentos_groupchat_policy_get", { goalId: selected }).catch(() => null) : null;
    rubricPolicy = selected ? await invoke<RubricPolicy>(
      "agentos_rubric_get", { goalId: selected }).catch(() => null) : null;
    specAnchor = selected ? await invoke<SpecAnchor>(
      "agentos_spec_anchor_get", { goalId: selected }).catch(() => null) : null;
    decisionPolicy = selected ? await invoke<DecisionPolicy>(
      "agentos_decision_policy_get", { goalId: selected }).catch(() => null) : null;
    flowLabels = await invoke<FlowLabel[]>(
      "agentos_flow_label_list", { goalId: selected }).catch(() => []);
    flowPolicy = selected ? await invoke<typeof flowPolicy>(
      "agentos_flow_policy_get", { goalId: selected }).catch(() => null) : null;
    todoState = selected ? await invoke<typeof todoState>(
      "agentos_todo_list", { goalId: selected }).catch(() => null) : null;
    dispatchGate = selected ? await invoke<typeof dispatchGate>(
      "agentos_dispatch_gate_get", { goalId: selected }).catch(() => null) : null;
    watchdog = selected ? await invoke<WatchdogState>(
      "agentos_watchdog_get", { goalId: selected }).catch(() => null) : null;
    tokenBudget = selected ? await invoke<TokenBudgetState>(
      "agentos_token_budget_get", { goalId: selected }).catch(() => null) : null;
    routerState = selected ? await invoke<RouterState>(
      "agentos_router_get", { goalId: selected }).catch(() => null) : null;
    toolSelector = selected ? await invoke<typeof toolSelector>(
      "agentos_tool_selector_get", { goalId: selected }).catch(() => null) : null;
    checkpoints = selected ? await invoke<CheckpointState>(
      "agentos_checkpoint_list", { goalId: selected }).catch(() => null) : null;
    verifierState = selected ? await invoke<VerifierState>(
      "agentos_verifier_get", { goalId: selected }).catch(() => null) : null;
    injectionState = selected ? await invoke<InjectionState>(
      "agentos_injection_get", { goalId: selected }).catch(() => null) : null;
    experimentState = selected ? await invoke<ExperimentState>(
      "agentos_experiment_get", { goalId: selected }).catch(() => null) : null;
    hooksState = selected ? await invoke<HooksState>(
      "agentos_hooks_get", { goalId: selected }).catch(() => null) : null;
    trajectoryState = await invoke<TrajectoryState>(
      "agentos_trajectory_get", { goalId: selected }).catch(() => null);
    groundingState = selected ? await invoke<GroundingState>(
      "agentos_grounding_get", { goalId: selected }).catch(() => null) : null;
    toolGuardState = await invoke<ToolGuardState>(
      "agentos_tool_guard_get").catch(() => null);
    memoryLifecycle = await invoke<MemoryLifecycleState>(
      "agentos_memory_lifecycle_get").catch(() => null);
    toolAllowlist = await invoke<typeof toolAllowlist>(
      "agentos_tool_allowlist_get").catch(() => null);
    judgeState = selected ? await invoke<JudgeState>(
      "agentos_judge_get", { goalId: selected }).catch(() => null) : null;
    retentionState = await invoke<RetentionState>(
      "agentos_retention_get").catch(() => null);
    memoryGuard = await invoke<MemoryGuardState>(
      "agentos_memory_guard_get").catch(() => null);
    regressionState = await invoke<RegressionState>(
      "agentos_regression_get").catch(() => null);
    toolScope = await invoke<ToolScopeState>(
      "agentos_tool_scope_get").catch(() => null);
    a2aHosts = await invoke<A2aHostsState>(
      "agentos_a2a_hosts_get").catch(() => null);
    evalFreeze = await invoke<EvalFreezeState>(
      "agentos_eval_freeze_get",
      { datasetId: evalFreeze?.datasetId ?? "" }).catch(() => null);
    replayState = selected ? await invoke<ReplayState>(
      "agentos_replay_get", { goalId: selected }).catch(() => null)
      : null;
    decisionLog = await invoke<DecisionLogState>(
      "agentos_decision_log_query",
      { source: "", verdict: "", keyword: "", limit: 30 })
      .catch(() => null);
    stepLimit = await invoke<StepLimitState>(
      "agentos_step_limit_get", { goalId: selected })
      .catch(() => null);
    memoryExpiry = await invoke<MemoryExpiryState>(
      "agentos_memory_expiry_get").catch(() => null);
    judgeCalibration = await invoke<JudgeCalibrationState>(
      "agentos_judge_calibration_get", { goalId: selected })
      .catch(() => null);
    mcpPin = await invoke<McpPinState>(
      "agentos_mcp_pin_get").catch(() => null);
    reviewQueue = await invoke<ReviewQueueState>(
      "agentos_review_queue_get").catch(() => null);
    driftState = await invoke<DriftState>(
      "agentos_drift_get").catch(() => null);
    delegationState = await invoke<DelegationState>(
      "agentos_delegation_get").catch(() => null);
    identityState = await invoke<IdentityState>(
      "agentos_identity_get").catch(() => null);
    actionTierState = await invoke<ActionTierState>(
      "agentos_action_tier_get").catch(() => null);
    stratifiedState = await invoke<StratifiedState>(
      "agentos_stratified_get").catch(() => null);
    inputDriftState = await invoke<InputDriftState>(
      "agentos_input_drift_get").catch(() => null);
    transcriptState = selected ? await invoke<TranscriptState>(
      "agentos_transcript_get", { goalId: selected }).catch(() => null)
      : null;
    credRotationState = await invoke<CredRotationState>(
      "agentos_cred_rotation_get").catch(() => null);
    releaseGateState = await invoke<ReleaseGateState>(
      "agentos_release_gate_get").catch(() => null);
    toolRateState = await invoke<ToolRateState>(
      "agentos_tool_rate_get").catch(() => null);
    killSwitchState = await invoke<KillSwitchState>(
      "agentos_kill_switch_get").catch(() => null);
    sloState = await invoke<SloState>(
      "agentos_slo_get").catch(() => null);
    mcpShadowState = await invoke<McpShadowState>(
      "agentos_mcp_shadow_get").catch(() => null);
    hijackState = await invoke<HijackState>(
      "agentos_hijack_get", { goalId: selected }).catch(() => null);
    circuitState = await invoke<CircuitState>(
      "agentos_circuit_get").catch(() => null);
    memoryIsolationState = await invoke<MemoryIsolationState>(
      "agentos_memory_isolation_get").catch(() => null);
    approvalFatigueState = await invoke<ApprovalFatigueState>(
      "agentos_approval_fatigue_get").catch(() => null);
    supplyChainState = await invoke<SupplyChainState>(
      "agentos_supply_chain_get").catch(() => null);
    auditChainState = await invoke<AuditChainState>(
      "agentos_audit_chain_get").catch(() => null);
    blastRadiusState = await invoke<BlastRadiusState>(
      "agentos_blast_radius_get", { goalId: selected })
      .catch(() => null);
    egressState = await invoke<EgressState>(
      "agentos_egress_get").catch(() => null);
    errorBudgetState = await invoke<ErrorBudgetState>(
      "agentos_error_budget_get").catch(() => null);
    toolAnomalyState = await invoke<ToolAnomalyState>(
      "agentos_tool_anomaly_get").catch(() => null);
    memoryQuarantineState = await invoke<MemoryQuarantineState>(
      "agentos_memory_quarantine_get").catch(() => null);
    routingState = await invoke<RoutingState>(
      "agentos_routing_get").catch(() => null);
    sandboxAuditState = await invoke<SandboxAuditState>(
      "agentos_sandbox_audit_get").catch(() => null);
    contractState = await invoke<ContractState>(
      "agentos_contract_get", { goalId: selected })
      .catch(() => null);
    credAnomalyState = await invoke<CredAnomalyState>(
      "agentos_cred_anomaly_get").catch(() => null);
    policyExceptionState = await invoke<PolicyExceptionState>(
      "agentos_policy_exception_get").catch(() => null);
    planDivergenceState = await invoke<PlanDivergenceState>(
      "agentos_plan_divergence_get", { goalId: selected })
      .catch(() => null);
    sideEffectState = await invoke<SideEffectState>(
      "agentos_side_effect_get").catch(() => null);
    intentState = await invoke<IntentState>(
      "agentos_intent_get", { goalId: selected }).catch(() => null);
    ghostState = await invoke<GhostState>(
      "agentos_ghost_get").catch(() => null);
    incidentState = await invoke<IncidentState>(
      "agentos_incident_get").catch(() => null);
    traceSummaryState = await invoke<TraceSummaryState>(
      "agentos_trace_summary_get", { goalId: selected })
      .catch(() => null);
    epistemicState = await invoke<EpistemicState>(
      "agentos_epistemic_get").catch(() => null);
    paramContractState = await invoke<ParamContractState>(
      "agentos_param_contract_get").catch(() => null);
    redteamState = await invoke<RedteamState>(
      "agentos_redteam_get").catch(() => null);
    scheduleRecheckState = await invoke<ScheduleRecheckState>(
      "agentos_schedule_recheck_get").catch(() => null);
    trustScoreState = await invoke<TrustScoreState>(
      "agentos_trust_score_get").catch(() => null);
    flightRecorderState = await invoke<FlightRecorderState>(
      "agentos_flight_recorder_get", { goalId: selected })
      .catch(() => null);

    failClosedState = await invoke<FailClosedState>(
      "agentos_fail_closed_get").catch(() => null);
    trustCeilingState = await invoke<TrustCeilingState>(
      "agentos_trust_ceiling_get").catch(() => null);
    siemExportState = await invoke<SiemExportState>(
      "agentos_siem_export_get", { goalId: selected })
      .catch(() => null);
    compliancePackState = await invoke<CompliancePackState>(
      "agentos_compliance_pack_get", { goalId: selected })
      .catch(() => null);
    approvalReplayState = await invoke<ApprovalReplayState>(
      "agentos_approval_replay_get", { goalId: selected })
      .catch(() => null);
    stateHistoryState = await invoke<StateHistoryState>(
      "agentos_state_history_get", { goalId: selected })
      .catch(() => null);
    compatRegistryState = await invoke<CompatRegistryState>(
      "agentos_compat_registry_get").catch(() => null);

    delegationRevokeState = await invoke<DelegationRevokeState>(
      "agentos_delegation_revoke_get").catch(() => null);
    outputGuardState = await invoke<OutputGuardState>(
      "agentos_output_guard_get").catch(() => null);
    shadowAgentState = await invoke<ShadowAgentState>(
      "agentos_shadow_agent_get").catch(() => null);

    trajectoryWatchState = await invoke<TrajectoryWatchState>(
      "agentos_trajectory_watch_get").catch(() => null);
    skillAccessState = await invoke<SkillAccessState>(
      "agentos_skill_access_get").catch(() => null);
    snapshotForkState = await invoke<SnapshotForkState>(
      "agentos_snapshot_fork_get", { goalId: selected })
      .catch(() => null);
    maturityState = await invoke<MaturityState>(
      "agentos_maturity_get").catch(() => null);
    riskRegisterState = await invoke<RiskRegisterState>(
      "agentos_risk_register_get").catch(() => null);
    timeMachineState = await invoke<TimeMachineState>(
      "agentos_time_machine_get", { goalId: selected })
      .catch(() => null);
    declarationGateState = await invoke<DeclarationGateState>(
      "agentos_declaration_gate_get").catch(() => null);

    evidenceMemoryState = await invoke<EvidenceMemoryState>(
      "agentos_evidence_memory_get").catch(() => null);
    compactionPinState = await invoke<CompactionPinState>(
      "agentos_compaction_pin_get").catch(() => null);
    escalationMemoryState = await invoke<EscalationMemoryState>(
      "agentos_escalation_memory_get").catch(() => null);

    fileContentGuardState = await invoke<FileContentGuardState>(
      "agentos_file_content_guard_get").catch(() => null);
    provenanceState = await invoke<ProvenanceState>(
      "agentos_provenance_policy_get").catch(() => null);
    iterationCheckpointState =
      await invoke<IterationCheckpointState>(
        "agentos_iteration_checkpoint_get", { goalId: selected })
        .catch(() => null);
    teamMemoryState = await invoke<TeamMemoryState>(
      "agentos_team_memory_get").catch(() => null);
    boardDriftState = await invoke<BoardDriftState>(
      "agentos_board_drift_get", { goalId: selected })
      .catch(() => null);
    timeWindowState = await invoke<TimeWindowState>(
      "agentos_time_window_get").catch(() => null);
    governanceSummaryState =
      await invoke<GovernanceSummaryState>(
        "agentos_governance_summary_get").catch(() => null);

    guardrailBudgetState = await invoke<GuardrailBudgetState>(
      "agentos_guardrail_budget_get").catch(() => null);
    failureClusterState = await invoke<FailureClusterState>(
      "agentos_failure_cluster_get").catch(() => null);
    policyConflictState = await invoke<PolicyConflictState>(
      "agentos_policy_conflict_get").catch(() => null);
    deferredScheduleState =
      await invoke<DeferredScheduleState>(
        "agentos_deferred_schedule_get").catch(() => null);
    auditTraceState = await invoke<AuditTraceState>(
      "agentos_audit_trace_get").catch(() => null);
    contextPackageState = await invoke<ContextPackageState>(
      "agentos_context_package_get").catch(() => null);
    semanticIntentState = await invoke<SemanticIntentState>(
      "agentos_semantic_intent_get").catch(() => null);
    codedFunctionState = await invoke<CodedFunctionState>(
      "agentos_coded_function_get").catch(() => null);
    memorySpaceSummaryState =
      await invoke<MemorySpaceSummaryState>(
        "agentos_memory_space_summary_get").catch(() => null);
    guardrailTimelineState =
      await invoke<GuardrailTimelineState>(
        "agentos_guardrail_timeline_get", { goalId: selected })
        .catch(() => null);
    traceEvalState = await invoke<TraceEvalState>(
      "agentos_trace_eval_get").catch(() => null);
    costEfficiencyState = await invoke<CostEfficiencyState>(
      "agentos_cost_efficiency_get", { goalId: selected })
      .catch(() => null);
    statefulGuardState = await invoke<StatefulGuardState>(
      "agentos_stateful_guard_get").catch(() => null);
    modelRouteState = await invoke<ModelRouteState>(
      "agentos_model_route_get").catch(() => null);
    toolStashState = await invoke<ToolStashState>(
      "agentos_tool_stash_get").catch(() => null);
    promptVersionState = await invoke<PromptVersionState>(
      "agentos_prompt_version_get").catch(() => null);
    failureImpactState = await invoke<FailureImpactState>(
      "agentos_failure_impact_get", { goalId: selected })
      .catch(() => null);
    gatewayBudgetState = await invoke<GatewayBudgetState>(
      "agentos_gateway_budget_get").catch(() => null);
    derivedCopyState = await invoke<DerivedCopyState>(
      "agentos_derived_copy_get").catch(() => null);
    costAlertState = await invoke<CostAlertState>(
      "agentos_cost_alert_get").catch(() => null);
    guardrailCoverageState =
      await invoke<GuardrailCoverageState>(
        "agentos_guardrail_coverage_get").catch(() => null);
    skillScanState = await invoke<SkillScanState>(
      "agentos_skill_scan_get").catch(() => null);
    decisionMemoryState = await invoke<DecisionMemoryState>(
      "agentos_decision_memory_get", { goalId: selected })
      .catch(() => null);
    anomalyState = await invoke<AnomalyState>(
      "agentos_anomaly_detect_get").catch(() => null);
    policyVersionState = await invoke<PolicyVersionState>(
      "agentos_policy_version_get").catch(() => null);
    modelValidationState = await invoke<ModelValidationState>(
      "agentos_model_validation_get").catch(() => null);
    relayState = await invoke<RelayState>(
      "agentos_relay_context_get", { goalId: selected })
      .catch(() => null);
    watermarkState = await invoke<WatermarkState>(
      "agentos_watermark_get").catch(() => null);
    subagentThreadState = await invoke<SubagentThreadState>(
      "agentos_subagent_thread_get", { goalId: selected })
      .catch(() => null);
    feedbackLoopState = await invoke<FeedbackLoopState>(
      "agentos_feedback_loop_get").catch(() => null);
    outcomeEvalState = await invoke<OutcomeEvalState>(
      "agentos_outcome_eval_get").catch(() => null);
    modelDeprecationState = await invoke<ModelDeprecationState>(
      "agentos_model_deprecation_get").catch(() => null);
    teamWaitState = await invoke<TeamWaitState>(
      "agentos_team_wait_get").catch(() => null);
    identityScopeState = await invoke<IdentityScopeState>(
      "agentos_identity_scope_get").catch(() => null);
    redteamScheduleState = await invoke<RedteamScheduleState>(
      "agentos_redteam_schedule_get").catch(() => null);
    reviewerDownState = await invoke<ReviewerDownState>(
      "agentos_reviewer_down_get").catch(() => null);
    fullCostState = await invoke<FullCostState>(
      "agentos_full_cost_get").catch(() => null);
    skillWorkflowState = await invoke<SkillWorkflowState>(
      "agentos_skill_workflow_get").catch(() => null);
    failureInsightState = await invoke<FailureInsightState>(
      "agentos_failure_insight_get").catch(() => null);
    sandboxBoundaryState = await invoke<SandboxBoundaryState>(
      "agentos_sandbox_boundary_get").catch(() => null);
    serviceSuspendState = await invoke<ServiceSuspendState>(
      "agentos_service_suspend_get").catch(() => null);
    ruleConflictState = await invoke<RuleConflictState>(
      "agentos_rule_conflict_get").catch(() => null);
    costAttributionState = await invoke<CostAttributionState>(
      "agentos_cost_attribution_get").catch(() => null);
    eventGovState = await invoke<EventGovState>(
      "agentos_event_governance_get").catch(() => null);
    memoryRbacState = await invoke<MemoryRbacState>(
      "agentos_memory_rbac_get").catch(() => null);
    opsIncidentState = await invoke<OpsIncidentState>(
      "agentos_ops_incident_get").catch(() => null);
    guardrailScopeState = await invoke<GuardrailScopeState>(
      "agentos_guardrail_scope_get").catch(() => null);
    toolL7State = await invoke<ToolL7State>(
      "agentos_tool_l7_get").catch(() => null);
    auditTraceLinkState = await invoke<AuditTraceLinkState>(
      "agentos_audit_trace_link_get").catch(() => null);
    tokenAttributionState = await invoke<TokenAttributionState>(
      "agentos_token_attribution_get").catch(() => null);
    policyDryrunState = await invoke<PolicyDryrunState>(
      "agentos_policy_dryrun_get").catch(() => null);
    deviationState = await invoke<DeviationState>(
      "agentos_deviation_disclosure_get").catch(() => null);
    mcpDomainState = await invoke<McpDomainState>(
      "agentos_mcp_domain_get").catch(() => null);
    const bl = await invoke<{ items: Record<string, unknown>[] }>(
      "agentos_board_list", { view: "all", sort: "updated" }).catch(() => null);
    boardList = bl?.items ?? [];
    if (!boardCurrent && boardList.length) boardCurrent = String(boardList[0].id ?? "");
    if (boardCurrent) {
      const bi = await invoke<{ items: Record<string, unknown>[]; members: Record<string, unknown>[]; skills: Record<string, unknown>[] }>(
        "agentos_board_items", { boardId: boardCurrent, sort: "updated" }).catch(() => null);
      boardItems = bi?.items ?? []; boardMembers = bi?.members ?? []; boardSkills = bi?.skills ?? [];
    }
  } catch (e) {
    message = `AgentOS 后端不可用：${String(e)}`;
  }
  paintPanel();
}

// 重绘保留输入草稿与焦点（派发中实时刷新不冲掉 providerId/uuid 等已填字段）
function paintPanel(): void {
  const el = document.getElementById("agentos-panel");
  if (!el) return;
  const saved = new Map<string, string>();
  const checks = new Map<string, boolean>();
  el.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(
    "input[id], textarea[id], select[id]").forEach((i) => {
    if (i instanceof HTMLInputElement && i.type === "checkbox") {
      checks.set(i.id, i.checked);
    } else saved.set(i.id, i.value);
  });
  const ae = document.activeElement as HTMLInputElement | null;
  const focus = ae && el.contains(ae) && ae.id
    ? { id: ae.id, start: ae.selectionStart, end: ae.selectionEnd } : null;
  el.innerHTML = panelHtml();
  el.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(
    "input[id], textarea[id], select[id]").forEach((i) => {
    if (i instanceof HTMLInputElement && i.type === "checkbox") {
      if (checks.has(i.id)) i.checked = checks.get(i.id)!;
    } else if (saved.has(i.id)) i.value = saved.get(i.id)!;
  });
  if (focus) {
    const next = document.getElementById(focus.id) as HTMLInputElement | null;
    if (next) {
      next.focus();
      try { next.setSelectionRange(focus.start, focus.end); } catch { /* select */ }
    }
  }
}

function esc(s: string): string {
  return s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
}

function goalTracesHtml(): string {
  if (!goalTraces.length) return `<div class="aos-empty">暂无节点运行记录（派发后自动记录，旧运行由事件账本补齐）</div>`;
  const t0 = Math.min(...goalTraces.map((t) => t.startedAtMs));
  const span = Math.max(...goalTraces.map((t) => t.startedAtMs + t.durationMs)) - t0 || 1;
  const color = (st: string) => st === "done" ? "#34d399" : st === "failed" ? "#f87171" : "#fbbf24";
  return goalTraces.map((t) => {
    const left = Math.round((t.startedAtMs - t0) / span * 55);
    const width = Math.max(2, Math.round(t.durationMs / span * 55));
    return `<div style="font-size:12px;margin:3px 0">
      <span style="display:inline-block;width:150px;overflow:hidden;vertical-align:top">
        ${esc(t.nodeTitle || t.kind || "节点")} · ${esc(t.status)}${t.retries ? ` · 重试${t.retries}` : ""}</span>
      <span style="display:inline-block;width:55%;vertical-align:top">
        <span style="display:inline-block;margin-left:${left}%;width:${width}%;height:10px;
          background:${color(t.status)};border-radius:3px"></span></span>
      <span class="aos-meta">${t.durationMs}ms · ${new Date(t.startedAtMs).toLocaleTimeString()}
        ${t.source === "event" ? "· 事件账本" : ""}</span>
      ${t.inputSummary ? `<div class="aos-meta" style="margin-left:150px">入：${esc(t.inputSummary.slice(0, 160))}</div>` : ""}
      ${t.outputSummary ? `<div class="aos-meta" style="margin-left:150px">出：${esc(t.outputSummary.slice(0, 160))}</div>` : ""}
      ${t.error ? `<div class="aos-meta" style="margin-left:150px;color:#f87171">${esc(t.error.slice(0, 200))}</div>` : ""}
    </div>`;
  }).join("");
}

function goalAppField(pm: GAppParam): string {
  const cur = goalVars[pm.name] ?? pm.defaultValue;
  const label = `${esc(pm.label)}${pm.required ? " *" : ""}（{{${esc(pm.name)}}}）`;
  if (pm.paramType === "select" && pm.options.length) {
    return `<label style="font-size:12px">${label}
      <select class="aos-select" data-goal-app-param="${esc(pm.name)}">
        ${pm.options.map((o) => `<option value="${esc(o)}" ${o === cur ? "selected" : ""}>${esc(o)}</option>`).join("")}
      </select></label>`;
  }
  if (pm.paramType === "bool") {
    return `<label class="aos-check"><input type="checkbox" data-goal-app-param="${esc(pm.name)}"
      ${cur === "true" ? "checked" : ""} /> ${label}</label>`;
  }
  return `<label style="font-size:12px">${label}
    <input class="aos-input" data-goal-app-param="${esc(pm.name)}"
      type="${pm.paramType === "number" ? "number" : "text"}" value="${esc(cur)}" /></label>`;
}


function stage5Html(): string {
  const kindLbl: Record<string, string> = { cron: "定时", file: "文件变化",
    goal_done: "目标完成" };
  const trigRows = autoTriggers.map((t) => `<div class="aos-item"><div class="aos-meta">
    <strong>${esc(t.name)}</strong> ${kindLbl[t.kind] ?? esc(t.kind)}「${esc(t.condition || "任一目标")}」
    → ${t.action === "dispatch_goal" ? "派发已有目标" : `建目标「${esc(t.actionTitle)}」预算 ${t.budgetLimit}`}
    ${t.budgetCap > 0 ? `· 上限 ${t.budgetCap}` : ""} · 冷却 ${t.cooldownSecs}s
    ${t.enabled ? "· 已开启" : "· 已关闭（默认）"}
    ${t.kind === "cron" && t.enabled && t.nextRunMs ? `· 下次 ${new Date(t.nextRunMs).toLocaleString()}（UTC 口径）` : ""}
    ${t.lastFiredMs ? `<br/>最近触发 ${new Date(t.lastFiredMs).toLocaleString()} ${esc(t.lastResult)}` : ""}
    <button class="aos-btn" data-auto-toggle="${t.id}:${t.enabled ? 0 : 1}">${t.enabled ? "关闭" : "开启"}</button>
    <button class="aos-btn" data-auto-del="${t.id}">删</button></div></div>`).join("");
  const wbRows = writebacks.map((w) => `<div class="aos-item"><div class="aos-meta">
    <strong>${esc(w.title)}</strong>（目标「${esc(w.goalTitle)}」）
    ${w.status === "pending" ? "· 待确认" : w.status === "approved" ? "· 已回写" : "· 已拒绝"}
    <br/>${esc(w.preview.slice(0, 160))}<br/><span class="aos-sub">${esc(w.citation)}</span>
    ${w.status === "pending" ? `<button class="aos-btn primary" data-wb-approve="${w.id}">确认回写</button>
    <button class="aos-btn" data-wb-reject="${w.id}">拒绝</button>` : ""}</div></div>`).join("");
  const tbl = (rows: Record<string, unknown>[], cols: [string, string][]) =>
    rows.length ? `<table style="border-collapse:collapse;font-size:12px"><tr>${
      cols.map((c) => `<th style="text-align:left;padding:2px 8px">${c[1]}</th>`).join("")}</tr>${
      rows.slice(0, 15).map((r) => `<tr>${cols.map((c) =>
        `<td style="padding:2px 8px">${esc(String(r[c[0]] ?? "-"))}</td>`).join("")}</tr>`).join("")}</table>`
      : `<div class="aos-empty">暂无数据（不编造）</div>`;
  const step = replaySteps[replayIdx];
  return `
  <section class="aos-card" data-aos-anchor="automation"><h3>自动化触发器（阶段5）</h3>
    <div class="aos-sub">定时（cron，UTC 口径）/文件变化（路径指纹轮询）/目标完成 → 建目标（planned 待派发）或派发已有目标（走既有派发路径，审批不绕过）。
    默认全部关，逐个开启；防重复（幂等键+冷却）；预算超上限拒绝并留审计。前端每分钟轮询扫描，应用未运行时不触发（定时错过重开只补一次）。</div>
    <div class="aos-row">
      <input class="aos-input" id="auto-name" style="width:120px" placeholder="触发器名" />
      <select class="aos-select" id="auto-kind" style="width:auto">
        <option value="cron">定时 cron</option><option value="file">文件变化</option>
        <option value="goal_done">目标完成</option></select>
      <input class="aos-input" id="auto-condition" style="flex:1;width:auto"
        placeholder="cron 如 0 9 * * * / 文件路径 / 来源目标 id（空=任一）" /></div>
    <div class="aos-row">
      <select class="aos-select" id="auto-action" style="width:auto">
        <option value="create_goal">建目标</option><option value="dispatch_goal">派发已有目标</option></select>
      <input class="aos-input" id="auto-title" style="flex:1;width:auto" placeholder="新目标标题（建目标时）" />
      <select class="aos-select" id="auto-target" style="width:auto">
        <option value="">派发目标（派发时选）</option>
        ${goals.map((g) => `<option value="${g.id}">${esc(g.title)}</option>`).join("")}</select>
      <input class="aos-input" id="auto-budget" type="number" value="10" style="width:70px" title="建目标预算（估算）" />
      <input class="aos-input" id="auto-cap" type="number" value="0" style="width:70px" title="预算上限（0=不限）" />
      <input class="aos-input" id="auto-cooldown" type="number" value="300" style="width:80px" title="冷却秒" />
      <button class="aos-btn primary" id="auto-add">新建（默认关）</button>
      <button class="aos-btn" id="auto-scan">立即扫描</button></div>
    <div class="aos-grid">${trigRows || `<div class="aos-empty">暂无触发器</div>`}</div>
    ${triggerLogs.filter((l) => l.source === "automation").length
      ? `<h3>最近触发记录</h3><div class="aos-grid">${triggerLogs
          .filter((l) => l.source === "automation").slice(0, 8).map((l) =>
          `<div class="aos-item"><div class="aos-meta">${l.ok ? "✓" : "✗"} ${esc(l.detail.slice(0, 140))} ${new Date(l.createdAtMs).toLocaleString()}</div></div>`).join("")}</div>` : ""}
  </section>
  <section class="aos-card"><h3>知识回写（待确认）</h3>
    <div class="aos-sub">目标完成/产物生成后自动生成待回写，不自动写入；确认后才写知识库（writeback）+ 项目记忆，带来源引用；可拒绝。</div>
    <div class="aos-row"><button class="aos-btn" id="wb-generate" ${selected ? "" : "disabled"}>为当前目标生成待回写</button></div>
    <div class="aos-grid">${wbRows || `<div class="aos-empty">暂无待回写（目标完成并有产物后出现）</div>`}</div>
  </section>
  <section class="aos-card"><h3>迷你速问</h3>
    <div class="aos-sub">${esc(quickSettings?.note ?? "默认关")}。边界：唤起的是主窗浮层（非独立迷你窗）；应用内也可按 Ctrl+Shift+Space 打开浮层。</div>
    <div class="aos-row">
      <label class="aos-check"><input id="quick-enabled" type="checkbox"
        ${quickSettings?.enabled ? "checked" : ""} /> 开启全局快捷键</label>
      <input class="aos-input" id="quick-shortcut" style="width:240px"
        value="${esc(quickSettings?.shortcut ?? "CommandOrControl+Shift+Space")}" />
      <button class="aos-btn" id="quick-save">保存</button>
      <span class="aos-meta">${quickSettings?.enabled
        ? (quickSettings.registered ? "已注册生效" : "已开启但未注册（可能被占用）") : "未开启"}</span>
      <button class="aos-btn primary" id="quick-open">打开速问浮层</button></div>
  </section>
  <section class="aos-card"><h3>成本报表</h3>
    <div class="aos-sub">${esc(costReport?.note ?? "")}</div>
    <h3>按目标（估算）</h3>${tbl(costReport?.byGoal ?? [],
      [["title", "目标"], ["status", "状态"], ["spent", "已消耗(估算)"], ["budgetLimit", "预算"], ["doneNodes", "完成节点"], ["nodes", "节点"], ["tokenCost", "token成本"]])}
    <h3>按账号</h3>${tbl(costReport?.byAccount ?? [],
      [["providerId", "平台"], ["accountUuid", "账号"], ["doneNodes", "完成"], ["nodes", "节点"], ["cost", "成本"]])}
    <h3>按日（token 用量）</h3>${tbl(costReport?.byDay ?? [],
      [["day", "日期"], ["cost", "成本"], ["calls", "调用"]])}
    <h3>按周（token 用量）</h3>${tbl(costReport?.byWeek ?? [],
      [["week", "周（周一起）"], ["cost", "成本"], ["calls", "调用"]])}
  </section>
  <section class="aos-card"><h3>运行回放（事件账本）</h3>
    <div class="aos-sub">选当前目标后按事件时间序重演：播放/步进查看每步目标状态与节点开始/完成/失败累计。</div>
    <div class="aos-row">
      <button class="aos-btn" id="replay-load" ${selected ? "" : "disabled"}>加载当前目标回放</button>
      <button class="aos-btn" id="replay-prev" ${replaySteps.length ? "" : "disabled"}>上一步</button>
      <button class="aos-btn" id="replay-next" ${replaySteps.length ? "" : "disabled"}>下一步</button>
      <button class="aos-btn" id="replay-play" ${replaySteps.length ? "" : "disabled"}>${replayTimer ? "暂停" : "播放"}</button>
      <span class="aos-meta">${replaySteps.length ? `第 ${replayIdx + 1}/${replaySteps.length} 步` : "未加载"}</span></div>
    ${step ? `<div class="aos-item"><div class="aos-meta">
      #${step.seq} ${esc(step.kind)} · ${new Date(step.createdAtMs).toLocaleString()}
      · 目标状态 ${esc(step.goalStatus)} · 开始 ${step.started} / 完成 ${step.done} / 失败 ${step.failed}
      <br/>${esc(step.payload.slice(0, 240))}</div></div>
      <div class="aos-grid" style="max-height:180px;overflow:auto">${replaySteps.map((st, i) =>
        `<div class="aos-item" ${i === replayIdx ? 'style="outline:1px solid #2dd4bf"' : ""}>
         <div class="aos-meta">#${st.seq} ${esc(st.kind)} ${esc(st.payload.slice(0, 80))}</div></div>`).join("")}</div>`
      : `<div class="aos-empty">暂无回放数据</div>`}
    ${stage5Out ? `<div class="aos-msg">${esc(stage5Out)}</div>` : ""}
  </section>`;
}

// ---- 导航独立视图（Mary 实测反馈：点左导航直接出对应内容，不滚动定位长页） ----
// panelHtml 仍组装全部卡片（复用现有渲染/事件），渲染时按当前视图过滤卡片：
// 每张顶层 aos-card 按锚点/标题归类，只输出当前视图的卡片；治理类卡片归
// governance（设置页入口），不污染项目/目标等页面。
export type AgentosPanelView =
  | "projects" | "goals" | "skills" | "kb" | "automation" | "governance";
let panelView: AgentosPanelView = "goals";
export function setAgentosPanelView(v: AgentosPanelView): void { panelView = v; }
export function getAgentosPanelView(): AgentosPanelView { return panelView; }

const PANEL_VIEW_META: Record<AgentosPanelView, { title: string; desc: string }> = {
  projects: { title: "项目", desc: "项目工作空间：资料、作品、笔记同置，产物带版本与引用。" },
  goals: { title: "目标", desc: "新建目标、任务图、派发到已登录账号并回填。" },
  skills: { title: "技能模式", desc: "模式/SOP 模板、技能库、团队预设与工具接入。" },
  kb: { title: "知识库", desc: "文档/网页入库检索、长期记忆与知识回写。" },
  automation: { title: "自动化", desc: "触发器、定时任务、速问、成本报表与运行回放。默认关，逐个开启。" },
  governance: { title: "治理与高级", desc: "护栏、审计、评测与政策类高级卡片（设置页进入）。" },
};

function classifyCard(title: string, anchor: string): AgentosPanelView {
  if (anchor === "projects") return "projects";
  if (anchor === "goals") return "goals";
  if (anchor === "kb") return "kb";
  if (anchor === "skills" || anchor === "patterns") return "skills";
  if (anchor === "automation") return "automation";
  const has = (...ks: string[]) => ks.some((k) => title.includes(k));
  if (has("项目工作空间", "产物", "Artifacts", "看板", "多账号桌面", "笔记本工具")) return "projects";
  if (has("知识库", "长期记忆", "记忆", "知识回写")) return "kb";
  if (has("自动化触发器", "迷你速问", "定时", "Webhook", "触发", "成本报表",
    "运行回放", "生命周期钩子", "事件触发")) return "automation";
  if (has("Skills", "模式/SOP", "团队预设", "技能", "MCP", "A2A", "AG-UI",
    "工具", "沙箱", "编码智能体")) return "skills";
  if (has("新建目标", "目标列表", "派发", "App Mode", "指挥官", "Group Chat",
    "图大纲", "多模型", "账号池", "节点 Traces", "运行报告", "Todo",
    "Handoff", "Checkpoint", "状态作用域", "上下文")) return "goals";
  return "governance";
}

function filterPanelHtml(full: string): string {
  const marker = '<section class="aos-card"';
  const first = full.indexOf(marker);
  if (first < 0) return full;
  const prefix = full.slice(0, first);
  const chunks = full.slice(first).split(marker).filter(Boolean);
  const kept: { body: string; prio: number }[] = [];
  let suffix = "";
  for (const chunk of chunks) {
    const card = marker + chunk;
    const anchor = /data-aos-anchor="([^"]*)"/.exec(chunk)?.[1] ?? "";
    const title = /<h3>([^<]*)<\/h3>/.exec(chunk)?.[1] ?? "";
    // 最后一张卡片后带 </div> 收尾，分离出来保证结构完整
    const closeIdx = card.lastIndexOf("</section>");
    const body = closeIdx >= 0 ? card.slice(0, closeIdx + "</section>".length) : card;
    const tail = closeIdx >= 0 ? card.slice(closeIdx + "</section>".length) : "";
    if (tail.includes("</div>")) suffix = tail;
    if (classifyCard(title, anchor) === panelView) {
      // 本视图主卡（带锚点）排最前，如项目页先出项目工作空间
      kept.push({ body, prio: anchor === panelView || (panelView === "skills" && anchor === "patterns") ? 0 : 1 });
    }
  }
  kept.sort((a, b) => a.prio - b.prio);
  const meta = PANEL_VIEW_META[panelView];
  const header = `<section class="aos-card aos-view-head"><h3>${meta.title}</h3>
    <div class="aos-sub">${meta.desc}</div></section>`;
  const empty = kept.length ? ""
    : `<section class="aos-card"><div class="aos-empty">本页暂无内容。</div></section>`;
  return `${prefix}${header}${kept.map((k) => k.body).join("\n")}${empty}${suffix || "</div>"}`;
}

function panelHtml(): string {
  const statusZh: Record<string, string> = {
    pending: "待处理", running: "运行中", done: "已完成", failed: "失败",
    awaiting_approval: "待审批", planned: "已计划", paused: "已暂停",
    skipped: "已跳过", compensated: "已补偿",
  };
  const goalRows = goals.map((g) =>
    `<div class="aos-item ${g.id === selected ? "active" : ""}">
       <button class="aos-title" data-agentos-goal="${g.id}">${esc(g.title)}</button>
       <div class="aos-meta"><span class="aos-badge">${esc(g.template)}</span>
       ${esc(statusZh[g.status] ?? g.status)} · 预算≈${g.budgetSpent}/${g.budgetLimit}（按已派发节点估算）</div></div>`).join("");
  const nodeRows = nodes.map((n) => {
    // 审批节点展示待确认内容全文（上游产出）+ 候选图/视频，不盲批
    let approvalHtml = "";
    if (n.status === "awaiting_approval") {
      const upstream = (n.dependsOn ?? [])
        .map((id) => nodes.find((u) => u.id === id)).filter(Boolean) as Node[];
      const content = upstream.length
        ? upstream.map((u) => `【${u.title}】\n${u.output || "（上游尚无产出）"}`).join("\n\n")
        : (n.prompt ?? "");
      const urls = [...(content.match(/https?:\/\/[^\s"'<>）)]+/g) ?? []),
        ...(content.match(/cache:[A-Za-z0-9._-]+/g) ?? [])];
      const imgs = urls.filter((u) => /\.(png|jpe?g|webp|gif|bmp)(\?|$)/i.test(u));
      const vids = urls.filter((u) => /\.(mp4|mov|webm)(\?|$)/i.test(u));
      approvalHtml = `<div class="aos-meta"><strong>待确认内容：</strong></div>
        <pre class="aos-meta" style="white-space:pre-wrap;max-height:320px;overflow:auto">${esc(content)}</pre>
        ${imgs.length ? `<div style="display:flex;gap:6px;flex-wrap:wrap">${imgs.map((u) =>
          u.startsWith("cache:")
            ? `<img data-cache-file="${esc(u.slice(6))}" style="width:120px;height:120px;object-fit:cover;border-radius:6px" />`
            : `<img src="${esc(u)}" style="width:120px;height:120px;object-fit:cover;border-radius:6px" />`).join("")}</div>` : ""}
        ${vids.map((u) => u.startsWith("cache:")
          ? `<video data-cache-file="${esc(u.slice(6))}" controls style="max-width:240px"></video>`
          : `<video src="${esc(u)}" controls style="max-width:240px"></video>`).join("")}
        ${n.title.includes("选图") && !imgs.length
          ? `<div class="aos-meta" style="color:#f87171">无候选图：上游尚未产出图片链接/附件，不要盲目批准；先重跑关键帧出图节点。</div>` : ""}`;
    }
    return `<div class="aos-item"><div class="aos-meta"><strong>${esc(n.title)}</strong>
     （${esc(n.kind)}）— ${esc(statusZh[n.status] ?? n.status)}${n.status === "failed"
       ? ` <span class="aos-badge">失败分类：${esc(classifyFailure(n.output ?? "").label)}</span>
          <span>${esc(classifyFailure(n.output ?? "").advice)}</span>` : ""}
     ${n.status === "awaiting_approval"
       ? `<button class="aos-btn primary" data-agentos-approve="${n.id}">批准</button>` : ""}
     <button class="aos-btn" data-agentos-rerun="${n.id}">从此节点重跑</button>
     </div>${approvalHtml}
     ${n.output && n.status !== "awaiting_approval"
       ? `<div class="aos-meta">${esc(n.output.slice(0, 300))}</div>
          ${n.output.length > 300
            ? `<details><summary class="aos-meta">产出全文</summary>
               <pre class="aos-meta" style="white-space:pre-wrap;max-height:320px;overflow:auto">${esc(n.output)}</pre></details>` : ""}`
       : ""}</div>`;
  }).join("");
  const full = `
  <div class="aos-wrap">
    ${message ? `<div class="aos-msg">${esc(message)}</div>` : ""}
    <section class="aos-card" data-aos-anchor="goals"><h3>新建目标</h3>
      <div class="aos-sub">选模板展开任务图，再派发到已登录账号自动回填。</div>
      <input class="aos-input" id="agentos-title" placeholder="目标，如：分析新能源行业机会" />
      <div class="aos-row">
        <select class="aos-select" id="agentos-template" style="flex:1;width:auto">
          <option value="peer">PEER 分析</option><option value="doe">DOE</option>
          <option value="sop">角色 SOP</option><option value="ppt">PPT 流水线</option><option value="debate">辩论（正反+裁判）</option>
          <option value="vote">投票选方案</option><option value="score">评审打分选优</option><option value="intake">问题分类+参数提取</option><option value="groupchat">Group Chat 群聊编排</option>
        </select>
        <input class="aos-input" id="agentos-budget" type="number" value="10" min="0" style="width:90px" title="预算上限" />
      </div>
      <div class="aos-row">
        <button class="aos-btn primary" id="agentos-create">创建目标（展开任务图）</button>
        <button class="aos-btn" id="agentos-advance">推进调度</button>
        <button class="aos-btn" id="agentos-refresh">刷新</button>
      </div>
    </section>
    <section class="aos-card"><h3>目标列表</h3>
      <div class="aos-grid">${goalRows || `<div class="aos-empty">暂无目标</div>`}</div>
      ${nodeRows ? `<h3>任务节点</h3><div class="aos-grid">${nodeRows}</div>` : ""}
    </section>
    <section class="aos-card"><h3>派发到已登录账号</h3>
      <input class="aos-input" id="agentos-provider" placeholder="派发 providerId（如 doubao/chatgpt）" />
      <input class="aos-input" id="agentos-account" placeholder="派发账号 uuid（已登录账号）" />
      <label class="aos-check"><input id="agentos-usekb" type="checkbox" checked /> 派发时注入知识库引用</label>
      <label class="aos-check"><input id="agentos-usemem" type="checkbox" checked /> 派发时注入长期记忆（账号池故障转移自动启用）</label>
      <div class="aos-row"><span class="aos-meta">上下文变量 {{名}}：</span>
      <input class="aos-input" id="agentos-var-name" style="width:110px" placeholder="变量名" />
      <input class="aos-input" id="agentos-var-value" style="flex:1;width:auto" placeholder="变量值" />
      <button class="aos-btn" id="agentos-var-set">设置变量</button>
      <span class="aos-meta">${Object.entries(goalVars).map(([k, v]) => `{{${esc(k)}}}=${esc(v)}`).join(" · ")}</span></div>
      <div class="aos-row"><input class="aos-input" id="agentos-guard-required" style="flex:1;width:auto"
        placeholder="Guardrail 必需关键词（逗号分隔，可空）" />
      <input class="aos-input" id="agentos-guard-minlen" type="number" value="0" style="width:90px" title="最小字数" />
      <label class="aos-check"><input id="agentos-guard-json" type="checkbox" /> 要求 JSON</label></div>
      <div class="aos-row">
        <button class="aos-btn primary" id="agentos-dispatch" ${dispatching ? "disabled" : ""}>派发并自动回填</button>
        <button class="aos-btn" id="agentos-resume">额度重置后续跑（追加预算 10）</button>
      </div>
    </section>
    <section class="aos-card"><h3>App Mode 参数面板</h3>
      <div class="aos-sub">把当前目标暴露的参数（变量总线 + prompt 的 {{变量}}）生成简洁表单，填参后一键派发，隐藏内部节点细节。分类/提取节点规则模式不需账号。</div>
      ${selected ? (goalAppParams.length
        ? `<div style="display:grid;gap:6px">${goalAppParams.map(goalAppField).join("")}</div>`
        : `<div class="aos-empty">暂无暴露参数（设置变量或在节点 prompt 中写 {{变量}} 后出现）</div>`)
        : `<div class="aos-empty">先在目标列表选择一个目标</div>`}
      <div class="aos-row">
        <input class="aos-input" id="agentos-app-provider" placeholder="providerId（确定性节点可空）" style="width:180px" />
        <input class="aos-input" id="agentos-app-account" placeholder="已登录账号 uuid（确定性节点可空）" style="width:220px" />
        <button class="aos-btn primary" id="agentos-app-run" ${dispatching || !selected ? "disabled" : ""}>填参运行</button>
      </div>
      ${nodes.filter((n) => n.status === "done" && n.output.trim()).length
        ? `<div><strong>运行结果</strong>${nodes.filter((n) => n.status === "done" && n.output.trim())
            .map((n) => `<div style="font-size:12px">[${esc(n.kind)}] ${esc(n.title)}：${esc(n.output.slice(0, 400))}</div>`).join("")}</div>` : ""}
    </section>
    <section class="aos-card"><h3>节点 Traces</h3>
      <div class="aos-sub">每节点开始/结束/耗时/状态/重试/入出摘要，时间线 + 耗时条；旧运行由事件账本补齐。</div>
      ${goalTracesHtml()}
      <div class="aos-row"><button class="aos-btn" id="agentos-traces-clear" ${selected ? "" : "disabled"}>清空当前目标记录</button></div>
    </section>
    <section class="aos-card" data-aos-anchor="kb"><h3>知识库</h3>
      <div class="aos-row"><input class="aos-input" id="agentos-kb-file" style="flex:1;width:auto" placeholder="导入文件路径（pdf/docx/xlsx/md/txt）" />
      <button class="aos-btn" id="agentos-kb-import-file">导入文件</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-kb-url" style="flex:1;width:auto" placeholder="导入网页 URL" />
      <button class="aos-btn" id="agentos-kb-import-url">导入网页</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-kb-query" style="flex:1;width:auto" placeholder="检索问题" />
      <button class="aos-btn" id="agentos-kb-search">检索</button></div>
      <div class="aos-grid">${kbDocs.map((d) => `<div class="aos-item"><div class="aos-meta">《${esc(d.name)}》${d.chunks} 块</div></div>`).join("") || `<div class="aos-empty">暂无文档</div>`}</div>
      ${kbHits.length ? `<div class="aos-grid">${kbHits.map((h, i) => `<div class="aos-item"><div class="aos-meta">[${i + 1}] 《${esc(h.docName)}》${esc(h.text.slice(0, 200))}…（${h.score.toFixed(3)}）</div></div>`).join("")}</div>` : ""}
      <h3>Embedding</h3>
      <input class="aos-input" id="agentos-emb-base" placeholder="Embedding Base URL（API 或本地 Ollama）" />
      <input class="aos-input" id="agentos-emb-model" placeholder="Embedding 模型名" />
      <input class="aos-input" id="agentos-emb-key" type="password" placeholder="Embedding API Key（本地可空）" />
      <div class="aos-row"><button class="aos-btn" id="agentos-emb-save">保存配置并重建索引</button></div>
    </section>

    <section class="aos-card"><h3>账号池（故障转移）</h3>
      <div class="aos-sub">派发失败自动换池中下一个账号，失败账号指数冷却。单账号填写仍可兜底。</div>
      <div class="aos-row"><input class="aos-input" id="agentos-pool-provider" style="flex:1;width:auto" placeholder="providerId" />
      <input class="aos-input" id="agentos-pool-account" style="flex:1;width:auto" placeholder="账号 uuid" />
      <input class="aos-input" id="agentos-pool-label" style="width:110px" placeholder="备注名" />
      <button class="aos-btn" id="agentos-pool-add">加入池</button></div>
      <div class="aos-grid">${pool.map((a) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(a.label || a.accountUuid.slice(0, 8))}</strong> ${esc(a.providerId)}
        ${a.enabled ? "" : "（已禁用）"}${a.cooldownUntilMs > Date.now() ? "（冷却中）" : ""}
        失败 ${a.failCount}${a.note ? ` · ${esc(a.note.slice(0, 60))}` : ""}
        <button class="aos-btn" data-agentos-pool-toggle="${a.id}:${a.enabled ? 0 : 1}">${a.enabled ? "禁用" : "启用"}</button>
        <button class="aos-btn" data-agentos-pool-del="${a.id}">删</button></div></div>`).join("")
        || `<div class="aos-empty">池为空，派发将用上方单账号</div>`}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-policy-timeout" type="number" value="360" style="width:110px" title="超时秒" />
        <input class="aos-input" id="agentos-policy-conc" type="number" value="3" style="width:90px" title="并发上限" />
        <button class="aos-btn" id="agentos-policy-save">保存派发策略（超时秒/并发）</button></div>
    </section>
    <section class="aos-card"><h3>指挥官拆解</h3>
      <div class="aos-sub">用已登录账号把目标拆成任务图，生成后先人工确认计划再执行。</div>
      <input class="aos-input" id="agentos-cmd-title" placeholder="目标标题" />
      <input class="aos-input" id="agentos-cmd-input" placeholder="目标详情（可选）" />
      <div class="aos-row"><button class="aos-btn primary" id="agentos-cmd-run">派发指挥官生成计划</button></div>
    </section>
    <section class="aos-card"><h3>长期记忆</h3>
      <div class="aos-row"><input class="aos-input" id="agentos-mem-title" style="flex:1;width:auto" placeholder="记忆标题" />
      <input class="aos-input" id="agentos-mem-content" style="flex:2;width:auto" placeholder="记忆内容" />
      <button class="aos-btn" id="agentos-mem-add">添加</button>
      <button class="aos-btn" id="agentos-mem-distill">从当前目标沉淀</button></div>
      <div class="aos-grid">${memories.map((m) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(m.title)}</strong> ${esc(m.content.slice(0, 160))}
        <button class="aos-btn" data-agentos-mem-del="${m.id}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无记忆</div>`}</div>
    </section>
    <section class="aos-card"><h3>运行报告 / 全局概览</h3>
      ${overview ? `<div class="aos-meta">目标 ${overview.goals}（完成 ${overview.goalsDone}）·
        节点成功率 ${Math.round((overview.nodeSuccessRate ?? 0) * 100)}% · 总成本 ${overview.totalCost}
        · 记忆 ${overview.memories} · 知识库 ${overview.kbDocs} · 画布 ${overview.canvasProjects}
        · 账号池 ${overview.poolAccounts}（冷却 ${overview.poolCooling}）· 触发失败 ${overview.triggerFailures}</div>` : ""}
      <div class="aos-row"><button class="aos-btn" id="agentos-report">生成当前目标报告</button>
      <button class="aos-btn" id="agentos-replay">运行回放（事件时间线）</button>
      <button class="aos-btn" id="agentos-events-export">导出事件流JSONL</button></div>
      ${costStats?.byTemplate.length ? `<div class="aos-meta">成本按模板：${costStats.byTemplate.map((t) => {
        const max = Math.max(...costStats!.byTemplate.map((x) => x.cost), 1);
        return `<div>${esc(t.template)} ${t.cost.toFixed(2)}（${t.goals} 目标）
          <span style="display:inline-block;height:10px;background:#2dd4bf;border-radius:3px;width:${Math.round(t.cost / max * 160)}px"></span></div>`;
      }).join("")}</div>` : ""}
      ${replay ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:280px;overflow:auto">${esc(replay)}</pre>` : ""}
      ${report ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:320px;overflow:auto">${esc(report)}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>产物溯源（脱敏）</h3>
      <div class="aos-sub">导出产物/报告内嵌溯源：生成时间、节点链、模板、账号类型/模型；不含账号标识、cookie、key、本地路径。画布导出 JSON 同样内嵌并脱敏。</div>
      <div class="aos-row"><button class="aos-btn" id="agentos-prov-view" ${selected ? "" : "disabled"}>查看当前目标溯源</button>
      <button class="aos-btn" id="agentos-prov-export-json" ${selected ? "" : "disabled"}>复制产物 JSON（带溯源）</button>
      <button class="aos-btn" id="agentos-prov-export-md" ${selected ? "" : "disabled"}>复制产物 Markdown（带溯源）</button></div>
      ${provenance ? `<div class="aos-meta">${esc(provenance.scope)}「${esc(provenance.title)}」· 模板 ${esc(provenance.template)}
        · 生成 ${new Date(provenance.generatedAtMs).toLocaleString()} · 总成本 ${provenance.totalCost.toFixed(2)}<br/>${esc(provenance.note)}</div>
        <div class="aos-grid">${provenance.nodeChain.map((n, i) => `<div class="aos-item"><div class="aos-meta">
          ${i + 1}. <strong>${esc(n.title)}</strong>（${esc(n.kind)}）${esc(n.status)}
          · 账号类型 ${esc(n.providerType || "-")}${n.model ? ` · 模型 ${esc(n.model)}` : ""}
          ${n.retries ? ` · 重试 ${n.retries}` : ""}${n.dependsOnTitles.length ? ` · 依赖 ${n.dependsOnTitles.map(esc).join("、")}` : ""}
        </div></div>`).join("")}</div>` : ""}
    </section>
    <section class="aos-card"><h3>多模型对比评测</h3>
      <div class="aos-sub">同一 prompt 并发派发账号池全部启用账号，并排比较回复。</div>
      <div class="aos-row"><input class="aos-input" id="agentos-compare-prompt" style="flex:1;width:auto"
        placeholder="对比 prompt" />
      <button class="aos-btn primary" id="agentos-compare-run">并发对比</button>
      <input class="aos-input" id="agentos-compare-keys" style="width:180px" placeholder="评分关键词（逗号分隔）" />
      <button class="aos-btn" id="agentos-compare-score">自动评分</button>
      <button class="aos-btn" id="agentos-eval-save">保存评测</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-sweep-template" style="flex:1;width:auto"
        placeholder="扫描模板，如：分析{{value}}市场（用账号池第一个账号）" />
      <textarea class="aos-input" id="agentos-sweep-values" rows="2" style="width:200px"
        placeholder="每行一个参数值"></textarea>
      <button class="aos-btn" id="agentos-sweep-run">参数扫描</button></div>
      ${evalHistory.length ? `<div class="aos-meta">评测历史：${evalHistory.slice(0, 5).map((h) =>
        `${new Date(h.createdAtMs).toLocaleString()}「${esc(h.prompt.slice(0, 40))}」`).join(" · ")}</div>` : ""}
      ${compareOut.length ? `<div class="aos-grid">${compareOut.map((c) =>
        `<div class="aos-item"><div class="aos-meta"><strong>${esc(c.label)}</strong>${c.score !== undefined ? ` · 评分 ${c.score.toFixed(0)}/100` : ""}<br/>${esc(c.reply.slice(0, 600))}</div></div>`).join("")}</div>` : ""}
    </section>
    <section class="aos-card"><h3>沙箱工具</h3>
      <div class="aos-meta">工具注册表：${toolRegistry.map((t) =>
        `${esc(t.name)}（${esc(t.description)}${t.needsApproval ? "·需审批" : ""}）`).join(" · ")}</div>
      <div class="aos-sub">文件只允许在沙箱目录内，写文件需确认；调用全部记审计。</div>
      <div class="aos-row"><input class="aos-input" id="agentos-tool-path" style="flex:1;width:auto" placeholder="沙箱内相对路径，如 notes/a.md" />
      <button class="aos-btn" id="agentos-tool-list">列目录</button>
      <button class="aos-btn" id="agentos-tool-read">读文件</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-tool-content" style="flex:1;width:auto" placeholder="写入内容" />
      <label class="aos-check"><input id="agentos-tool-approved" type="checkbox" /> 已确认写入</label>
      <button class="aos-btn" id="agentos-tool-write">写文件</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-tool-url" style="flex:1;width:auto" placeholder="HTTP GET URL" />
      <button class="aos-btn" id="agentos-tool-http">抓取</button></div>
      ${toolOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:240px;overflow:auto">${esc(toolOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>定时任务 / 触发日志</h3>
      <div class="aos-row">
        <select class="aos-select" id="agentos-sch-preset" style="width:auto">
          <option value="0 9 * * *">每天 9:00</option><option value="0 * * * *">每小时</option>
          <option value="0 9 * * 1">每周一 9:00</option><option value="custom">自定义 cron</option>
        </select>
        <input class="aos-input" id="agentos-sch-cron" style="width:130px" placeholder="自定义 cron" />
        <input class="aos-input" id="agentos-sch-input" style="flex:1;width:auto" placeholder="到期目标内容" />
        <button class="aos-btn" id="agentos-sch-add">添加定时</button></div>
      <div class="aos-row"><span class="aos-meta">重叠策略（上一轮未结束又到期时）：</span>
        <select class="aos-select" id="agentos-sch-overlap" style="width:auto">
          <option value="skip">skip 跳过本次</option>
          <option value="queue">queue 排队等上一轮</option>
          <option value="parallel">parallel 并行（限上限）</option>
        </select>
        <input class="aos-input" id="agentos-sch-parallel" type="number" value="2" min="1" max="20"
          style="width:70px" title="parallel 上限" />
        <label class="aos-check"><input id="agentos-sch-backfill" type="checkbox" />
          错过补跑 backfill（逐个补，上限 10）</label></div>
      <div class="aos-grid">${schedules.map((sc) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(sc.name)}</strong> ${esc(sc.cron)} ${sc.enabled ? "" : "（停用）"}
        下次 ${new Date(sc.nextRunMs).toLocaleString()}
        · 重叠 ${esc(sc.overlapPolicy || "skip")}${sc.overlapPolicy === "parallel" ? `≤${sc.parallelLimit}` : ""}
        ${sc.backfill ? "· backfill 补跑" : ""}
        <select class="aos-select" data-agentos-sch-policy="${sc.id}" style="width:auto">
          ${["skip", "queue", "parallel"].map((o) =>
            `<option value="${o}" ${o === sc.overlapPolicy ? "selected" : ""}>${o}</option>`).join("")}
        </select>
        <input class="aos-input" data-agentos-sch-limit="${sc.id}" type="number"
          value="${sc.parallelLimit || 1}" min="1" max="20" style="width:60px" title="parallel 上限" />
        <label class="aos-check"><input type="checkbox" data-agentos-sch-backfill="${sc.id}"
          ${sc.backfill ? "checked" : ""} /> backfill</label>
        <button class="aos-btn" data-agentos-sch-policy-save="${sc.id}">保存策略</button>
        <button class="aos-btn" data-agentos-sch-toggle="${sc.id}:${sc.enabled ? 0 : 1}">${sc.enabled ? "停用" : "启用"}</button>
        <button class="aos-btn" data-agentos-sch-del="${sc.id}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无定时</div>`}</div>
      ${scheduleRuns.length ? `<h3>定时运行记录</h3><div class="aos-grid">${scheduleRuns.map((r) =>
        `<div class="aos-item"><div class="aos-meta">${esc(r.scheduleName)} · ${esc(r.status)}
        （${esc(r.detail)}）计划 ${new Date(r.scheduledForMs).toLocaleString()}</div></div>`).join("")}</div>` : ""}
      ${triggerLogs.length ? `<h3>触发日志</h3><div class="aos-grid">${triggerLogs.map((l) =>
        `<div class="aos-item"><div class="aos-meta">${l.ok ? "✓" : "✗ 失败"} ${esc(l.source)} ${esc(l.detail.slice(0, 120))} ${new Date(l.createdAtMs).toLocaleString()}</div></div>`).join("")}</div>` : ""}
    </section>
    ${stage5Html()}
    <section class="aos-card"><h3>MCP 双向</h3>
      <div class="aos-sub">出站：把目标/画布发布为 MCP 工具（tools/list），经本地监听 POST /mcp 提供，开关+token（只存哈希，生成时仅显示一次；需在下方 Webhook 卡片启动监听）。
      入站：登记外部 MCP server，画布「MCP工具」节点或此处手动调用（HTTP JSON-RPC，超时/审计，失败明确报错）。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-mcp-publish-on" type="checkbox"
          ${mcpPublish?.enabled ? "checked" : ""} /> 发布开关</label>
        <span class="aos-meta">${mcpPublish ? `${esc(mcpPublish.endpoint)} · token ${mcpPublish.hasToken ? "已设置" : "未设置"} · ${mcpPublish.tools.length} 个工具` : ""}</span>
        <button class="aos-btn" id="agentos-mcp-token-gen">生成 token</button>
        <button class="aos-btn" id="agentos-mcp-export">复制客户端配置</button></div>
      ${mcpPublish?.tools.length ? `<div class="aos-meta">工具清单：${mcpPublish.tools.map((t) =>
        `${esc(t.name)}`).join(" · ")}</div>` : ""}
      <div class="aos-row"><input class="aos-input" id="agentos-mcp-name" style="width:130px" placeholder="外部 server 名称" />
      <input class="aos-input" id="agentos-mcp-url" style="flex:1;width:auto" placeholder="http(s)://…/mcp" />
      <input class="aos-input" id="agentos-mcp-cred" style="width:180px" placeholder="credential:凭据名（可选）" />
      <button class="aos-btn" id="agentos-mcp-add">登记 server</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-mcp-tools" rows="2" style="flex:1"
        placeholder='工具清单 JSON（可选，登记后可点「发现工具」自动拉取）：[{"name":"echo","description":"回显"}]'></textarea></div>
      <div class="aos-grid">${mcpServers.map((sv) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(sv.name)}</strong> ${esc(sv.url)} ${sv.enabled ? "" : "（禁用）"}
        ${sv.credentialRef ? `· ${esc(sv.credentialRef)}` : ""}
        <br/>工具：${sv.tools.map((t) => esc(t.name)).join("、") || "（未登记，先发现）"}
        <button class="aos-btn" data-agentos-mcp-discover="${sv.id}">发现工具</button>
        <button class="aos-btn" data-agentos-mcp-pick="${sv.id}">选为调用目标</button>
        <button class="aos-btn" data-agentos-mcp-toggle="${sv.id}:${sv.enabled ? 0 : 1}">${sv.enabled ? "禁用" : "启用"}</button>
        <button class="aos-btn" data-agentos-mcp-del="${sv.id}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无外部 MCP server</div>`}</div>
      <div class="aos-row"><input class="aos-input" id="agentos-mcp-call-tool" style="width:160px" placeholder="工具名" />
      <input class="aos-input" id="agentos-mcp-call-args" style="flex:1;width:auto" placeholder='arguments JSON，如 {"text":"hi"}' />
      <input class="aos-input" id="agentos-mcp-call-timeout" type="number" value="30" style="width:80px" title="超时秒" />
      <button class="aos-btn primary" id="agentos-mcp-call">调用工具</button></div>
      ${mcpOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:240px;overflow:auto">${esc(mcpOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>A2A 双向（agent↔agent）</h3>
      <div class="aos-sub">出站：发布 Agent Card（模板/画布为 skills，脱敏）到
      /.well-known/agent-card.json，远端经 POST /a2a message/send 建目标、
      tasks/get 查状态与产物、tasks/cancel 取消（开关+token 只存哈希，
      需启动本地监听）。入站：登记远端 agent，发现卡片后发任务并轮询。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-a2a-publish-on" type="checkbox"
          ${a2aPublish?.enabled ? "checked" : ""} /> 发布开关</label>
        <span class="aos-meta">${a2aPublish ? `${esc(a2aPublish.cardUrl)} · token ${a2aPublish.hasToken ? "已设置" : "未设置"} · ${a2aPublish.card.skills.length} 个 skills` : ""}</span>
        <button class="aos-btn" id="agentos-a2a-token-gen">生成 token</button>
        <button class="aos-btn" id="agentos-a2a-card-copy">复制 Agent Card</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-a2a-name" style="width:130px" placeholder="远端 agent 名称" />
      <input class="aos-input" id="agentos-a2a-url" style="flex:1;width:auto" placeholder="http(s)://远端地址（卡片在 /.well-known/ 下）" />
      <input class="aos-input" id="agentos-a2a-cred" style="width:180px" placeholder="credential:凭据名（可选）" />
      <button class="aos-btn" id="agentos-a2a-add">登记 agent</button></div>
      <div class="aos-grid">${a2aAgents.map((ag) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(ag.name)}</strong> ${esc(ag.url)} ${ag.enabled ? "" : "（禁用）"}
        ${ag.credentialRef ? `· ${esc(ag.credentialRef)}` : ""}
        <br/>卡片：${ag.card?.name ? `${esc(ag.card.name)} · skills ${(ag.card.skills ?? []).map((k) => esc(k.id)).join("、") || "无"}` : "（未发现）"}
        <button class="aos-btn" data-agentos-a2a-discover="${ag.id}">发现卡片</button>
        <button class="aos-btn" data-agentos-a2a-pick="${ag.id}">选为发送目标</button>
        <button class="aos-btn" data-agentos-a2a-del="${ag.id}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无远端 agent</div>`}</div>
      <div class="aos-row"><input class="aos-input" id="agentos-a2a-text" style="flex:1;width:auto" placeholder="发给远端 agent 的任务文本" />
      <input class="aos-input" id="agentos-a2a-template" style="width:120px" placeholder="模板（可选）" />
      <button class="aos-btn primary" id="agentos-a2a-send">发送任务</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-a2a-taskid" style="flex:1;width:auto" placeholder="taskId（发送后自动填入）" />
      <button class="aos-btn" id="agentos-a2a-poll">轮询任务状态</button></div>
      ${a2aOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:240px;overflow:auto">${esc(a2aOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>AG-UI 事件流</h3>
      <div class="aos-sub">当前目标运行映射为 AG-UI 类型化事件（RUN/STEP/TEXT_MESSAGE/
      TOOL_CALL/STATE_SNAPSHOT/STATE_DELTA），JSONL 供外部前端或工具消费，内容脱敏。</div>
      <div class="aos-row"><button class="aos-btn" id="agentos-agui-preview" ${selected ? "" : "disabled"}>预览事件流</button>
      <button class="aos-btn" id="agentos-agui-export" ${selected ? "" : "disabled"}>复制 JSONL 事件流</button></div>
      ${aguiOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:280px;overflow:auto">${esc(aguiOut.slice(0, 6000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>评测集与回归对比</h3>
      <div class="aos-sub">dataset 条目（input/expected/断言）确定性评分，不依赖账号；
      断言支持 contains/not_contains/equals/min_length/json_valid/
      json_path_equals/keywords_all 等。多次运行保存 pass rate 并逐项对比回归。</div>
      <div class="aos-row"><input class="aos-input" id="agentos-evalds-name" style="width:160px" placeholder="评测集名称" />
      <input class="aos-input" id="agentos-evalds-desc" style="flex:1;width:auto" placeholder="说明（可选）" />
      <button class="aos-btn" id="agentos-evalds-create">创建评测集</button></div>
      <div class="aos-grid">${evalDatasets.map((ds) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(ds.name)}</strong> ${esc(ds.description)} · ${ds.items.length} 条
        ${ds.id === evalPick ? "· 当前" : ""}
        <button class="aos-btn" data-agentos-evalds-pick="${ds.id}">选为当前</button>
        <button class="aos-btn" data-agentos-evalds-runs="${ds.id}">运行历史</button>
        <button class="aos-btn" data-agentos-evalds-del="${ds.id}">删</button>
        ${ds.items.map((it) => `<br/>· ${esc(it.input.slice(0, 60))}` +
          `${it.expected ? ` → 期望含「${esc(it.expected.slice(0, 40))}」` : ""}` +
          `${it.assertions.length ? ` · 断言 ${it.assertions.map((a) => esc(a.type)).join("/")}` : ""}` +
          ` <button class="aos-btn" data-agentos-evalitem-del="${it.id}">删条目</button>`).join("")}
        </div></div>`).join("")
        || `<div class="aos-empty">暂无评测集</div>`}</div>
      <div class="aos-row"><input class="aos-input" id="agentos-evalitem-input" style="flex:1;width:auto" placeholder="条目 input（给目标/账号的输入）" />
      <input class="aos-input" id="agentos-evalitem-expected" style="width:180px" placeholder="期望包含（可选）" />
      <button class="aos-btn" id="agentos-evalitem-add">添加条目到当前集</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-evalitem-assertions" rows="2" style="flex:1"
        placeholder='断言 JSON（可选）：[{"type":"contains","value":"结论"},{"type":"min_length","value":"100"}]'></textarea></div>
      <div class="aos-row"><input class="aos-input" id="agentos-eval-run-label" style="width:160px" placeholder="运行标签，如 改版前" />
      <textarea class="aos-input" id="agentos-eval-outputs" rows="2" style="flex:1"
        placeholder='各条目输出 JSON 数组（与条目顺序对齐）：["输出1","输出2"]'></textarea>
      <button class="aos-btn primary" id="agentos-eval-score">评分并保存运行</button></div>
      ${evalOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:280px;overflow:auto">${esc(evalOut.slice(0, 6000))}</pre>` : ""}
    </section>
    <section class="aos-card" data-aos-anchor="skills"><h3>Skills 库（SKILL.md）</h3>
      <div class="aos-sub">标准 Agent Skills 格式：frontmatter name/description + 正文。
      列表只显示元数据（渐进披露），按任务描述匹配后才取全文；
      同名导入留版本快照可回滚。匹配结果可写入当前目标变量 skill_context 注入派发。</div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-skill-md" rows="4" style="flex:1"
        placeholder="粘贴 SKILL.md 全文导入：---&#10;name: market-research&#10;description: 市场调研时使用&#10;---&#10;# 步骤…"></textarea>
      <button class="aos-btn" id="agentos-skill-import">导入 SKILL.md</button></div>
      <div class="aos-grid">${skills.map((sk) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(sk.name)}</strong> v${sk.version} ${sk.enabled ? "" : "（禁用）"}
        · 正文 ${sk.bodyChars} 字<br/>${esc(sk.description)}
        <button class="aos-btn" data-agentos-skill-view="${esc(sk.name)}">看全文</button>
        <button class="aos-btn" data-agentos-skill-export="${esc(sk.name)}">复制导出</button>
        <button class="aos-btn" data-agentos-skill-versions="${esc(sk.name)}">版本</button>
        <button class="aos-btn" data-agentos-skill-toggle="${esc(sk.name)}:${sk.enabled ? 0 : 1}">${sk.enabled ? "禁用" : "启用"}</button>
        <button class="aos-btn" data-agentos-skill-del="${esc(sk.name)}">删</button>
        </div></div>`).join("")
        || `<div class="aos-empty">暂无技能（导入 SKILL.md 后出现）</div>`}</div>
      <div class="aos-row"><input class="aos-input" id="agentos-skill-query" style="flex:1;width:auto" placeholder="任务描述，如：帮我做竞品市场调研" />
      <button class="aos-btn primary" id="agentos-skill-match">匹配技能</button>
      <button class="aos-btn" id="agentos-skill-apply" ${selected ? "" : "disabled"}>最佳匹配写入目标变量</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-skill-rollback-name" style="width:160px" placeholder="回滚技能名" />
      <input class="aos-input" id="agentos-skill-rollback-version" type="number" style="width:90px" placeholder="版本号" />
      <button class="aos-btn" id="agentos-skill-rollback">回滚到该版本</button></div>
      ${skillOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:280px;overflow:auto">${esc(skillOut.slice(0, 6000))}</pre>` : ""}
    </section>

    <section class="aos-card" data-aos-anchor="patterns"><h3>模式/SOP 模板库（阶段 3）</h3>
      <div class="aos-sub">模板是可复用对象：阶段/角色槽位/输入输出/确认门。
      一键建目标展开为任务图；编辑留版本，预置模板可复制后改删副本。</div>
      <div class="aos-row"><input class="aos-input" id="agentos-pattern-title" style="flex:1;width:auto"
        placeholder="新目标标题（用下方模板一键建目标）" />
      <input class="aos-input" id="agentos-pattern-budget" type="number" style="width:110px"
        placeholder="预算上限" value="10" /></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-pattern-input" rows="3" style="flex:1"
        placeholder="目标详情（带货必填商品信息：名称/价格/规格/目标人群/主卖点/合规红线；未填的参数下游不得编造，标注待确认）"></textarea></div>
      <div class="aos-grid">${patternTpls.map((t) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(t.name)}</strong> <span class="aos-badge">${esc(t.key)}</span>
        v${t.version}${t.builtin ? " · 预置" : ""}<br/>${esc(t.description)}<br/>
        ${t.stages.map((st) => `${esc(st.title)}(${esc(st.role)}${st.gate !== "none" ? "/" + esc(st.gate) : ""})`).join(" → ")}
        <br/><button class="aos-btn primary" data-agentos-pattern-goal="${esc(t.key)}">一键建目标</button>
        <button class="aos-btn" data-agentos-pattern-copy="${esc(t.key)}">复制</button>
        <button class="aos-btn" data-agentos-pattern-edit="${esc(t.key)}">编辑 JSON</button>
        ${t.builtin ? "" : `<button class="aos-btn" data-agentos-pattern-del="${esc(t.key)}">删</button>`}
        </div></div>`).join("")
        || `<div class="aos-empty">模板加载中…</div>`}</div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-pattern-json" rows="4" style="flex:1"
        placeholder='编辑/新建模板 JSON：{"key":"my_flow","name":"我的流程","description":"","stages":[{"key":"a","title":"步骤A","kind":"task","role":"执行","inputType":"目标","outputType":"产物","gate":"none","prompt":"…","dependsOn":[]}]}'></textarea>
      <button class="aos-btn" id="agentos-pattern-save">保存模板</button></div>
    </section>
    <section class="aos-card"><h3>团队预设（阶段 3）</h3>
      <div class="aos-sub">角色组合一键套用到当前项目（先在项目工作空间选中项目）；
      角色只给能力池路由建议，不自动绑账号、不自动切号。</div>
      <div class="aos-grid">${teamPresets.map((t) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(t.name)}</strong> <span class="aos-badge">${esc(t.key)}</span> v${t.version}<br/>
        ${esc(t.description)}<br/>
        ${t.roles.map((r) => `${esc(r.role)}(${esc(r.poolCapability)}池)`).join(" · ")}
        <br/><button class="aos-btn primary" data-agentos-team-apply="${esc(t.key)}"
          ${boardCurrent ? "" : "disabled"}>套用到当前项目</button>
        </div></div>`).join("")
        || `<div class="aos-empty">预设加载中…</div>`}</div>
    </section>
    <section class="aos-card"><h3>技能中央库（阶段 3）</h3>
      <div class="aos-sub">目录含版本与 SHA-256 哈希；最小加载先出计划预览、
      确认后才取正文；分发到账号/角色/项目默认不自动，未确认不落库。</div>
      <div class="aos-meta">技能 ${(skillLib?.skills ?? []).length} 个 ·
        Collection ${(skillLib?.collections ?? []).length} 个 ·
        已分发 ${(skillLib?.assignments ?? []).length} 条</div>
      <div class="aos-grid">${(skillLib?.skills ?? []).map((sk) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(String(sk.name))}</strong> v${String(sk.version)}
        · ${String(sk.bodyChars)} 字 · sha256 ${esc(String(sk.sha256).slice(0, 12))}…<br/>
        ${esc(String(sk.description ?? ""))}</div></div>`).join("")
        || `<div class="aos-empty">暂无技能（上方 Skills 库导入后出现）</div>`}</div>
      <div class="aos-row"><input class="aos-input" id="agentos-lib-query" style="flex:1;width:auto"
        placeholder="任务描述（最小加载计划预览）" />
      <button class="aos-btn" id="agentos-lib-plan">加载计划预览</button>
      <button class="aos-btn" id="agentos-lib-confirm">确认加载计划内技能</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-lib-coll-name" style="width:160px" placeholder="Collection 名" />
      <input class="aos-input" id="agentos-lib-coll-skills" style="flex:1;width:auto" placeholder="技能名，逗号分隔" />
      <button class="aos-btn" id="agentos-lib-coll-save">保存 Collection</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-lib-assign-skill" style="width:160px" placeholder="分发技能名" />
      <select class="aos-select" id="agentos-lib-assign-kind" style="width:110px">
        <option value="role">角色</option><option value="account">账号</option>
        <option value="project">项目</option></select>
      <input class="aos-input" id="agentos-lib-assign-target" style="flex:1;width:auto" placeholder="目标（角色名/账号/项目 id）" />
      <button class="aos-btn" id="agentos-lib-assign-preview">分发预览</button>
      <button class="aos-btn primary" id="agentos-lib-assign-confirm">确认分发</button></div>
      ${patternOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:280px;overflow:auto">${esc(patternOut.slice(0, 6000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>节点超时双策略 + 补偿</h3>
      <div class="aos-sub">当前目标的节点超时：run=总时长硬上限，idle=回复内容
      不再增长的停滞上限（0=不限）。超时后 fail=节点失败（先账号故障转移）、
      skip=带部分产物跳过下游照常、compensate=生成补偿节点接管下游（Saga）。
      派发时自动判定，也可对节点手动上报验证。</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-to-run" type="number" style="width:110px"
          placeholder="run 秒" value="${timeoutPolicy?.runTimeoutSecs ?? 0}" title="run 总时长上限秒（0=不限）" />
        <input class="aos-input" id="agentos-to-idle" type="number" style="width:110px"
          placeholder="idle 秒" value="${timeoutPolicy?.idleTimeoutSecs ?? 0}" title="idle 停滞上限秒（0=不限）" />
        <select class="aos-select" id="agentos-to-on">
          ${["fail", "skip", "compensate"].map((o) =>
            `<option value="${o}" ${timeoutPolicy?.onTimeout === o ? "selected" : ""}>${o}</option>`).join("")}
        </select>
        <input class="aos-input" id="agentos-to-comp" style="flex:1;width:auto"
          placeholder="补偿 prompt 模板（可选，{{node}}/{{reason}}/{{partial}}）"
          value="${esc(timeoutPolicy?.compensationPrompt ?? "")}" />
        <button class="aos-btn primary" id="agentos-to-save" ${selected ? "" : "disabled"}>保存策略</button></div>
      <div class="aos-grid">${nodes.map((n) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(n.title)}</strong> <span class="aos-badge">${esc(n.status)}</span>
        <button class="aos-btn" data-agentos-to-report="${n.id}:run">上报 run 超时</button>
        <button class="aos-btn" data-agentos-to-report="${n.id}:idle">上报 idle 超时</button>
        </div></div>`).join("")
        || `<div class="aos-empty">先选择目标</div>`}</div>
    </section>
    <section class="aos-card"><h3>人工反馈（outcome 路由）</h3>
      <div class="aos-sub">自由文本反馈自动归一为 approve（节点完成）/reject
      （节点失败）/revise（回 pending 返工，修订要求追加进 prompt）；
      也可显式指定。勾选学习时教训蒸馏进长期记忆（scope=feedback）。</div>
      <div class="aos-row">
        <select class="aos-select" id="agentos-fb-node">
          <option value="">目标级（只记录）</option>
          ${nodes.map((n) => `<option value="${n.id}">${esc(n.title)}（${esc(n.status)}）</option>`).join("")}
        </select>
        <select class="aos-select" id="agentos-fb-outcome">
          <option value="">自动归一</option><option value="approve">approve</option>
          <option value="reject">reject</option><option value="revise">revise</option>
        </select>
        <label class="aos-check"><input id="agentos-fb-learn" type="checkbox" checked /> 学习教训</label>
      </div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-fb-text" rows="2" style="flex:1"
        placeholder="反馈，如：数据太旧，请补充今年数据并调整结构"></textarea>
      <button class="aos-btn primary" id="agentos-fb-submit" ${selected ? "" : "disabled"}>提交反馈</button></div>
      ${feedbackOut ? `<pre class="aos-meta" style="white-space:pre-wrap">${esc(feedbackOut)}</pre>` : ""}
      <div class="aos-grid">${feedbacks.map((f) => `<div class="aos-item"><div class="aos-meta">
        <span class="aos-badge">${esc(f.outcome)}</span> ${esc(f.nodeTitle || "目标级")}
        · ${new Date(f.createdAtMs).toLocaleString()}<br/>${esc(f.text.slice(0, 160))}
        ${f.lesson ? `<br/>教训：${esc(f.lesson)}` : ""}</div></div>`).join("")
        || `<div class="aos-empty">暂无反馈记录</div>`}</div>
    </section>
    <section class="aos-card"><h3>状态作用域变量</h3>
      <div class="aos-sub">无前缀=本目标会话，user:=跨目标，app:=全应用，
      temp:=单次运行临时（可清空）。派发 prompt 合并四层（temp&gt;session&gt;
      user&gt;app），{{变量}} 与 {{user:变量}} 均可引用；classify/extract 的
      outputVar 带前缀时写对应层。值留空=删除。</div>
      <div class="aos-row"><input class="aos-input" id="agentos-sv-key" style="width:200px"
        placeholder="键，如 user:风格 / topic / temp:draft" />
      <input class="aos-input" id="agentos-sv-value" style="flex:1;width:auto" placeholder="值（留空删除）" />
      <button class="aos-btn primary" id="agentos-sv-set">写入</button>
      <button class="aos-btn" id="agentos-sv-clear-temp" ${selected ? "" : "disabled"}>清空 temp:</button></div>
      <div class="aos-grid">${scopedVars.map((v) => `<div class="aos-item"><div class="aos-meta">
        <strong>{{${esc(v.key)}}}</strong> <span class="aos-badge">${esc(v.scope)}</span>
        ${v.shadowed ? "（被上层遮蔽）" : ""} = ${esc(v.value.slice(0, 120))}
        </div></div>`).join("")
        || `<div class="aos-empty">暂无作用域变量</div>`}</div>
    </section>
    <section class="aos-card"><h3>Artifacts 版本化</h3>
      <div class="aos-sub">当前目标产物多版本保存（节点每次完成生成新版 output），
      可看版本、对比 diff、回滚（生成新版本不删历史，output 回滚同步节点产物）。</div>
      <div class="aos-grid">${artifactGroups.map((a) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(a.nodeTitle || a.nodeId.slice(0, 6))}</strong> · ${esc(a.name)}
        v${a.latestVersion}（共 ${a.versions} 版）${a.note ? ` · ${esc(a.note)}` : ""}
        · ${a.chars} 字<br/>${esc(a.preview.slice(0, 160))}
        <button class="aos-btn" data-agentos-art-versions="${a.nodeId}:${esc(a.name)}">版本</button>
        <button class="aos-btn" data-agentos-art-diff="${a.nodeId}:${esc(a.name)}">最新两版 diff</button>
        </div></div>`).join("")
        || `<div class="aos-empty">暂无产物（节点完成后自动生成）</div>`}</div>
      <div class="aos-row">
        <select class="aos-select" id="agentos-art-node">
          ${nodes.map((n) => `<option value="${n.id}">${esc(n.title)}</option>`).join("")}
        </select>
        <input class="aos-input" id="agentos-art-name" style="width:130px" placeholder="名称，默认 output" />
        <input class="aos-input" id="agentos-art-note" style="width:150px" placeholder="版本备注" />
        <input class="aos-input" id="agentos-art-rollback-version" type="number" style="width:90px" placeholder="回滚版本号" />
        <button class="aos-btn" id="agentos-art-rollback" ${selected ? "" : "disabled"}>回滚</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-art-content" rows="2" style="flex:1"
        placeholder="手动保存新版本内容（节点=上方所选，名称=上方名称）"></textarea>
      <button class="aos-btn" id="agentos-art-save" ${selected ? "" : "disabled"}>保存新版本</button></div>
      ${artifactOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:280px;overflow:auto">${esc(artifactOut.slice(0, 6000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>OpenTelemetry 导出</h3>
      <div class="aos-sub">当前目标节点 traces 导出 OTLP JSON（根 span=目标、
      子 span=节点，内容脱敏），可复制或 POST 到 Collector/Langfuse/Phoenix
      的 /v1/traces 端点（鉴权填 credential: 引用）。</div>
      <div class="aos-row"><button class="aos-btn" id="agentos-otel-export" ${selected ? "" : "disabled"}>预览并复制 OTLP JSON</button>
      <input class="aos-input" id="agentos-otel-endpoint" style="flex:1;width:auto"
        placeholder="OTLP 端点，如 http://localhost:4318" />
      <input class="aos-input" id="agentos-otel-cred" style="width:180px" placeholder="credential:凭据名（可选）" />
      <button class="aos-btn primary" id="agentos-otel-push" ${selected ? "" : "disabled"}>推送</button></div>
      ${otelOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:280px;overflow:auto">${esc(otelOut.slice(0, 6000))}</pre>` : ""}
    </section>

    <section class="aos-card"><h3>上下文压缩</h3>
      <div class="aos-sub">长目标历史折叠：旧节点产物抽取式摘要（首行+结论行）+
      最近 N 个节点完整产物，受总字数预算约束；启用后派发自动前缀注入，
      不再把全部上游原文塞进 prompt。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-cp-enabled" type="checkbox"
          ${compactionPolicy?.enabled ? "checked" : ""} /> 启用派发注入</label>
        <input class="aos-input" id="agentos-cp-max" type="number" style="width:130px"
          placeholder="预算字数" value="${compactionPolicy?.maxChars ?? 6000}" title="上下文总字数预算" />
        <input class="aos-input" id="agentos-cp-keep" type="number" style="width:110px"
          placeholder="保留最近" value="${compactionPolicy?.keepRecent ?? 3}" title="保留完整产物的最近节点数" />
        <button class="aos-btn primary" id="agentos-cp-save" ${selected ? "" : "disabled"}>保存策略</button>
        <button class="aos-btn" id="agentos-cp-run" ${selected ? "" : "disabled"}>立即压缩</button>
        <button class="aos-btn" id="agentos-cp-history" ${selected ? "" : "disabled"}>压缩历史</button></div>
      ${compactionOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:280px;overflow:auto">${esc(compactionOut.slice(0, 8000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>MCP elicitation（MRTR 补参）</h3>
      <div class="aos-sub">外部 MCP 工具返回 input_required 时在此补参后重试原请求
      （MCP 2026-07-28 Multi Round-Trip：inputResponses + requestState 原样回显）。
      form 模式索取密码/key/token 等敏感字段会被拒绝，请拒绝或要求 URL 模式；
      URL 模式先看清完整地址，确认后在浏览器完成再点已完成。</div>
      <div class="aos-row">
        <select class="aos-select" id="agentos-el-server" style="flex:1;width:auto">
          ${mcpServers.map((m) => `<option value="${m.id}">${esc(m.name)}${m.enabled ? "" : "（禁用）"}</option>`).join("")}
        </select>
        <input class="aos-input" id="agentos-el-tool" style="width:170px" placeholder="工具名" />
        <input class="aos-input" id="agentos-el-args" style="flex:1;width:auto" placeholder='arguments JSON，如 {"city":"上海"}' />
        <button class="aos-btn primary" id="agentos-el-call">调用（支持补参）</button>
        <button class="aos-btn" id="agentos-el-capability">能力声明</button></div>
      <div class="aos-grid">${elicitations.filter((e) => e.status === "pending").map((e) => `
        <div class="aos-item"><div class="aos-meta">
          <strong>${esc(e.serverName)}/${esc(e.tool)}</strong> · 第 ${e.round} 轮待补参
          · ${new Date(e.createdAtMs).toLocaleString()}</div>
          ${e.requests.map((r) => `<div class="aos-meta">${esc(r.message || "server 需要补充输入")}
            ${r.mode === "url" ? `<div>URL 模式（敏感交互在浏览器完成）：<code>${esc(r.url)}</code></div>` : ""}
            ${r.sensitiveFields.length ? `<div style="color:#f87171">⚠ form 模式索取敏感字段 ${esc(r.sensitiveFields.join(", "))}，提交将被拒绝</div>` : ""}
            ${r.fields.map((f) => f.options.length
              ? `<label style="font-size:12px">${esc(f.label)}${f.required ? " *" : ""}
                  <select class="aos-select" data-elicit-field="${e.id}:${esc(r.key)}:${esc(f.name)}">
                    ${f.options.map((o) => `<option value="${esc(o)}">${esc(o)}</option>`).join("")}
                  </select></label>`
              : f.fieldType === "boolean"
              ? `<label class="aos-check"><input type="checkbox"
                  data-elicit-field="${e.id}:${esc(r.key)}:${esc(f.name)}" /> ${esc(f.label)}${f.required ? " *" : ""}</label>`
              : `<input class="aos-input" style="width:180px"
                  data-elicit-field="${e.id}:${esc(r.key)}:${esc(f.name)}"
                  type="${f.fieldType === "string" ? "text" : "number"}"
                  placeholder="${esc(f.label)}${f.required ? " *" : ""}"
                  value="${esc(f.defaultValue)}" />`).join("")}
          </div>`).join("")}
          <div class="aos-row">
            <button class="aos-btn primary" data-agentos-el-submit="${e.id}">补参并重试</button>
            <button class="aos-btn" data-agentos-el-decline="${e.id}">拒绝</button></div>
        </div>`).join("") || `<div class="aos-empty">暂无待补参请求</div>`}</div>
      <div class="aos-meta">${elicitations.filter((e) => e.status !== "pending").slice(0, 5)
        .map((e) => `${esc(e.serverName)}/${esc(e.tool)} · ${esc(e.status)} · ${esc(e.resultText.slice(0, 100))}`).join("<br>")}</div>
      ${elicitationOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:240px;overflow:auto">${esc(elicitationOut.slice(0, 6000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Handoff 历史裁剪</h3>
      <div class="aos-sub">节点移交时按规则裁剪历史（OpenAI Agents SDK input_filter 形态）：
      summary_only 只带摘要、no_tool_outputs 去工具输出段、recent_only 只带最近 N 条、
      full 全量（仍受单节点上限）；附 typed 元数据。启用后派发自动前缀注入，
      也可写入变量 {{handoff_context}}。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-hf-enabled" type="checkbox"
          ${handoffPolicy?.enabled ? "checked" : ""} /> 启用派发注入</label>
        <select class="aos-select" id="agentos-hf-mode">
          ${["summary_only", "no_tool_outputs", "recent_only", "full"].map((o) =>
            `<option value="${o}" ${handoffPolicy?.mode === o ? "selected" : ""}>${o}</option>`).join("")}
        </select>
        <input class="aos-input" id="agentos-hf-recent" type="number" style="width:100px"
          placeholder="最近N" value="${handoffPolicy?.recentN ?? 3}" />
        <input class="aos-input" id="agentos-hf-max" type="number" style="width:120px"
          placeholder="单节点上限" value="${handoffPolicy?.maxCharsPerNode ?? 2000}" />
        <label class="aos-check"><input id="agentos-hf-meta" type="checkbox"
          ${handoffPolicy?.includeMetadata !== false ? "checked" : ""} /> typed 元数据</label>
        <button class="aos-btn primary" id="agentos-hf-save" ${selected ? "" : "disabled"}>保存策略</button></div>
      <div class="aos-row">
        <select class="aos-select" id="agentos-hf-node" style="flex:1;width:auto">
          <option value="">全部已完成节点</option>
          ${nodes.map((n) => `<option value="${n.id}">移交到「${esc(n.title)}」（取其祖先）</option>`).join("")}
        </select>
        <button class="aos-btn" id="agentos-hf-preview" ${selected ? "" : "disabled"}>预览裁剪</button>
        <button class="aos-btn" id="agentos-hf-apply" ${selected ? "" : "disabled"}>写入 {{handoff_context}}</button></div>
      ${handoffOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:280px;overflow:auto">${esc(handoffOut.slice(0, 8000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>图大纲 / 节点搜索</h3>
      <div class="aos-sub">目标/画布拓扑序文本大纲（缩进=依赖深度，脱敏不含账号标识），
      供指挥官与外部 agent 读图规划；节点搜索跨目标+画布按标题/类型/分组/prompt/产物加权。</div>
      <div class="aos-row">
        <select class="aos-select" id="agentos-graph-scope">
          <option value="goal">当前目标</option><option value="canvas">画布项目</option>
        </select>
        <select class="aos-select" id="agentos-graph-canvas" style="flex:1;width:auto">
          ${canvasProjects.map((c) => `<option value="${c.id}">${esc(c.title)}</option>`).join("")}
        </select>
        <button class="aos-btn primary" id="agentos-graph-outline">生成大纲并复制</button>
        <button class="aos-btn" id="agentos-graph-apply" ${selected ? "" : "disabled"}>大纲写入 {{graph_outline}}</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-graph-query" style="flex:1;width:auto"
          placeholder="搜索节点：标题/类型/分组/prompt/产物关键词" />
        <button class="aos-btn" id="agentos-graph-search">搜索</button></div>
      ${graphOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:320px;overflow:auto">${esc(graphOut.slice(0, 10000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>大载荷 claim-check</h3>
      <div class="aos-sub">超阈值产物外置到本地 claim 存储，库内只存引用+SHA-256+预览
      （Temporal External Storage 形态）；节点产物外置后 output 变为引用占位，
      可解析查看或恢复写回，解析时校验哈希。</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-cc-threshold" type="number" style="width:140px"
          placeholder="阈值字数" value="${claimThreshold}" />
        <button class="aos-btn" id="agentos-cc-policy-save">保存阈值</button>
        <select class="aos-select" id="agentos-cc-node" style="flex:1;width:auto">
          ${nodes.map((n) => `<option value="${n.id}">${esc(n.title)}（产物 ${n.output.length} 字）</option>`).join("")}
        </select>
        <label class="aos-check"><input id="agentos-cc-force" type="checkbox" /> 强制</label>
        <button class="aos-btn primary" id="agentos-cc-externalize" ${selected ? "" : "disabled"}>外置节点产物</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-cc-content" rows="2" style="flex:1"
        placeholder="手动外置大文本（名称填右侧）"></textarea>
        <input class="aos-input" id="agentos-cc-name" style="width:140px" placeholder="名称" />
        <button class="aos-btn" id="agentos-cc-store">手动外置</button></div>
      <div class="aos-grid">${claimChecks.map((c) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(c.name)}</strong>（${esc(c.scope)} · ${esc(c.status)}）${c.chars} 字
        · sha256 ${esc(c.sha256.slice(0, 12))}…<br>${esc(c.preview.slice(0, 120))}
        <button class="aos-btn" data-agentos-cc-resolve="${c.id}">解析</button>
        ${c.scope === "goal_node" ? `<button class="aos-btn" data-agentos-cc-restore="${c.id}">恢复写回</button>` : ""}
        <button class="aos-btn" data-agentos-cc-del="${c.id}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无外置产物</div>`}</div>
      ${claimOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:280px;overflow:auto">${esc(claimOut.slice(0, 8000))}</pre>` : ""}
    </section>

    <section class="aos-card"><h3>PII 中间件</h3>
      <div class="aos-sub">派发 prompt（输入）与账号回复落库前（输出）检测
      邮箱/手机号/银行卡(Luhn)/IP/MAC/API key/身份证(校验位)，策略
      redact 占位、mask 掩码、hash 确定性哈希、block 拦截不发出。
      命中样本只显示掩码。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-pii-enabled" type="checkbox"
          ${piiPolicy?.enabled ? "checked" : ""} /> 启用</label>
        <select class="aos-select" id="agentos-pii-strategy">
          ${["redact", "mask", "hash", "block"].map((o) =>
            `<option value="${o}" ${piiPolicy?.strategy === o ? "selected" : ""}>${o}</option>`).join("")}
        </select>
        <label class="aos-check"><input id="agentos-pii-input" type="checkbox"
          ${piiPolicy?.applyInput !== false ? "checked" : ""} /> 输入段</label>
        <label class="aos-check"><input id="agentos-pii-output" type="checkbox"
          ${piiPolicy?.applyOutput !== false ? "checked" : ""} /> 输出段</label>
        <button class="aos-btn primary" id="agentos-pii-save" ${selected ? "" : "disabled"}>保存策略</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-pii-text" rows="2" style="flex:1"
        placeholder="试扫文本，如：联系 zhang@example.com 或 13812345678"></textarea>
        <button class="aos-btn" id="agentos-pii-scan">试扫</button></div>
      ${piiOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:240px;overflow:auto">${esc(piiOut.slice(0, 6000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>工具搜索 / 延迟发现</h3>
      <div class="aos-sub">工具目录=内置沙箱工具+已登记 MCP 工具+Skills。按任务描述
      检索，只把选中工具说明注入 {{tool_context}}，其余延迟发现，不占 prompt。</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-ts-query" style="flex:1;width:auto"
          placeholder="任务描述或关键词，如：写文件 联网搜索" />
        <button class="aos-btn primary" id="agentos-ts-search">搜索工具</button>
        <button class="aos-btn" id="agentos-ts-catalog">全部目录</button>
        <button class="aos-btn" id="agentos-ts-save" ${selected ? "" : "disabled"}>选中写入 {{tool_context}}</button></div>
      <div class="aos-grid">${toolHits.map((e) => `<div class="aos-item"><div class="aos-meta">
        <label class="aos-check"><input type="checkbox" data-tool-pick="${esc(e.id)}"
          ${toolSelected.includes(e.id) ? "checked" : ""} />
        <strong>${esc(e.name)}</strong>（${esc(e.source)}${e.score ? ` · 分 ${e.score}` : ""}）
        ${e.needsApproval ? "【需审批】" : ""}</label><br>${esc(e.description)}</div></div>`).join("")
        || `<div class="aos-empty">先搜索或看全部目录，再勾选要加载的工具</div>`}</div>
      ${toolSearchOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(toolSearchOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>耐久审批门 + 幂等键</h3>
      <div class="aos-sub">审批绑定计划哈希：计划变了旧批准失效须重新申请；超时绝不
      自动批准（标 expired），临近过期升级提醒升级对象。幂等键由作用域+动作
      确定性派生，重试复用同键、重复认领返回既有结果不重执行。</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-ag-title" style="width:170px" placeholder="审批标题，如 删除生产数据" />
        <input class="aos-input" id="agentos-ag-plan" style="flex:1;width:auto" placeholder="计划内容（哈希绑定，变更须重新申请）" />
        <input class="aos-input" id="agentos-ag-ttl" type="number" style="width:110px" placeholder="有效分钟" value="60" />
        <input class="aos-input" id="agentos-ag-escalate" style="width:130px" placeholder="升级对象（可选）" />
        <button class="aos-btn primary" id="agentos-ag-create">申请审批</button>
        <button class="aos-btn" id="agentos-ag-sweep">扫描超时/升级</button></div>
      <div class="aos-grid">${approvalGates.map((g) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(g.title)}</strong> · ${esc(g.status)} · 哈希 ${esc(g.planHash.slice(0, 8))}…
        · 到期 ${new Date(g.expiresAtMs).toLocaleString()}
        ${g.escalateTo ? `· 升级 ${esc(g.escalateTo)}` : ""}
        ${g.decidedBy ? `· 决定人 ${esc(g.decidedBy)}` : ""}<br>${esc(g.planText.slice(0, 160))}
        ${(g.status === "pending" || g.status === "escalated") ? `
          <button class="aos-btn primary" data-agentos-ag-decide="${g.id}:approve">批准</button>
          <button class="aos-btn" data-agentos-ag-decide="${g.id}:reject">拒绝</button>` : ""}
        </div></div>`).join("") || `<div class="aos-empty">暂无审批门</div>`}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-idem-scope" style="width:140px" placeholder="幂等作用域，如 refund" />
        <input class="aos-input" id="agentos-idem-action" style="flex:1;width:auto" placeholder="动作内容，如 订单42 退款29元" />
        <button class="aos-btn" id="agentos-idem-claim">认领幂等键</button></div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-dg-enabled" type="checkbox"
          ${dispatchGate?.enabled ? "checked" : ""} /> 派发闸口（节点派发前须审批批准）</label>
        <input class="aos-input" id="agentos-dg-kinds" style="width:150px"
          placeholder="节点类型，逗号分隔" value="${esc((dispatchGate?.kinds ?? ["task"]).join(","))}" />
        <input class="aos-input" id="agentos-dg-ttl" type="number" style="width:110px"
          value="${dispatchGate?.ttlMinutes ?? 1440}" title="审批有效分钟" />
        <button class="aos-btn primary" id="agentos-dg-save" ${selected ? "" : "disabled"}>保存闸口</button></div>
      <div class="aos-sub">启用后指定类型节点派发前自动建审批门（绑定节点 prompt 哈希）并拦截，
      在上方批准后重新派发即放行；计划变更旧批准失效。</div>
      ${approvalOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(approvalOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Magentic 双账本</h3>
      <div class="aos-sub">task ledger（事实/计划/猜测）+ progress ledger
      （每轮完成判定/停滞检测/下一发言者）。停滞达上限自动 replan，
      resets 或 rounds 达上限终止；计划签核走耐久审批门（哈希绑定）。
      启用后双账本摘要每轮派发前缀注入。</div>
      <div class="aos-meta">状态 ${esc(magentic?.status ?? "idle")} ·
        第 ${magentic?.rounds ?? 0} 轮 · 停滞 ${magentic?.stalls ?? 0}/${magentic?.policy.maxStalls ?? 3}
        · replan ${magentic?.resets ?? 0}/${magentic?.policy.maxResets ?? 2}
        · 计划 ${esc(magentic?.planStatus ?? "draft")}
        ${magentic?.nextSpeaker ? `· 下一发言者 ${esc(magentic.nextSpeaker)}` : ""}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-mag-enabled" type="checkbox"
          ${magentic?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-mag-rounds" type="number" style="width:100px"
          value="${magentic?.policy.maxRounds ?? 20}" title="maxRounds" />
        <input class="aos-input" id="agentos-mag-stalls" type="number" style="width:90px"
          value="${magentic?.policy.maxStalls ?? 3}" title="maxStalls" />
        <input class="aos-input" id="agentos-mag-resets" type="number" style="width:90px"
          value="${magentic?.policy.maxResets ?? 2}" title="maxResets" />
        <button class="aos-btn primary" id="agentos-mag-policy-save" ${selected ? "" : "disabled"}>保存上限</button>
        <button class="aos-btn" id="agentos-mag-reset" ${selected ? "" : "disabled"}>重置计数</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-mag-facts" style="flex:1;width:auto"
          placeholder="事实（已确认）" value="${esc(magentic?.taskLedger.facts ?? "")}" />
        <input class="aos-input" id="agentos-mag-plan" style="flex:1;width:auto"
          placeholder="计划（签核对象）" value="${esc(magentic?.taskLedger.plan ?? "")}" />
        <input class="aos-input" id="agentos-mag-guesses" style="flex:1;width:auto"
          placeholder="猜测（待验证）" value="${esc(magentic?.taskLedger.guesses ?? "")}" />
        <button class="aos-btn" id="agentos-mag-ledger-save" ${selected ? "" : "disabled"}>保存 task ledger</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-mag-speaker" style="width:130px" placeholder="本轮发言者" />
        <input class="aos-input" id="agentos-mag-summary" style="flex:1;width:auto" placeholder="本轮摘要" />
        <label class="aos-check"><input id="agentos-mag-progress" type="checkbox" checked /> 有进展</label>
        <label class="aos-check"><input id="agentos-mag-satisfied" type="checkbox" /> 已完成</label>
        <input class="aos-input" id="agentos-mag-next" style="width:130px" placeholder="下一发言者" />
        <button class="aos-btn primary" id="agentos-mag-record" ${selected ? "" : "disabled"}>记录 progress</button></div>
      <div class="aos-row">
        <button class="aos-btn" id="agentos-mag-submit" ${selected ? "" : "disabled"}>计划送签核</button>
        <button class="aos-btn" id="agentos-mag-approve" ${selected ? "" : "disabled"}>签核通过（需审批门已批准）</button>
        <button class="aos-btn" id="agentos-mag-reject" ${selected ? "" : "disabled"}>签核驳回→replan</button></div>
      <div class="aos-grid">${(magentic?.history ?? []).slice(-8).reverse().map((h) =>
        `<div class="aos-item"><div class="aos-meta">第 ${h.round} 轮 ${esc(h.speaker)}
        · 进展=${h.progressMade} 完成=${h.satisfied} → <strong>${esc(h.action)}</strong>
        <br>${esc(h.summary.slice(0, 140))}</div></div>`).join("")
        || `<div class="aos-empty">暂无 progress 记录</div>`}</div>
      ${magenticOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(magenticOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Group Chat 编排</h3>
      <div class="aos-sub">新建目标选「Group Chat 群聊编排」模板展开主持人+成员链式发言
      （共享会话历史经上游产出注入）。orchestrator 按专长关键词选发言者，
      或轮询/@提及；max_rounds 硬上限与终止关键词自动收尾。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-gc-enabled" type="checkbox"
          ${groupchatPolicy?.enabled ? "checked" : ""} /> 启用</label>
        <select class="aos-select" id="agentos-gc-mode">
          ${["round_robin", "orchestrator", "mention"].map((o) =>
            `<option value="${o}" ${groupchatPolicy?.mode === o ? "selected" : ""}>${o}</option>`).join("")}
        </select>
        <input class="aos-input" id="agentos-gc-maxrounds" type="number" style="width:100px"
          value="${groupchatPolicy?.maxRounds ?? 12}" title="maxRounds 硬上限" />
        <input class="aos-input" id="agentos-gc-term" style="width:150px"
          placeholder="终止关键词" value="${esc(groupchatPolicy?.terminationKeyword ?? "【讨论结束】")}" />
        <button class="aos-btn primary" id="agentos-gc-save" ${selected ? "" : "disabled"}>保存策略</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-gc-members" rows="2" style="flex:1"
        placeholder="成员每行一位，格式：名称:专长关键词1,关键词2（如 数据派:数据,统计）">${esc((groupchatPolicy?.members ?? []).join("\n"))}</textarea></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-gc-last-speaker" style="width:130px" placeholder="上一发言者" />
        <input class="aos-input" id="agentos-gc-last-text" style="flex:1;width:auto" placeholder="上一条发言（选发言者依据）" />
        <input class="aos-input" id="agentos-gc-round" type="number" style="width:90px" value="1" title="当前轮次" />
        <button class="aos-btn" id="agentos-gc-next" ${selected ? "" : "disabled"}>选下一发言者</button>
        <button class="aos-btn" id="agentos-gc-transcript" ${selected ? "" : "disabled"}>共享会话历史</button></div>
      ${groupchatOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:240px;overflow:auto">${esc(groupchatOut.slice(0, 6000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Rubric 自评迭代</h3>
      <div class="aos-sub">评分量规（维度+权重+及格线）：确定性评分（关键词覆盖+长度），
      产出含 {"scores":{"维度":分}} 时采用账号自评分。启用后派发回复自动评分，
      未达标带反馈返工重派，达迭代上限熔断标失败。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-rub-enabled" type="checkbox"
          ${rubricPolicy?.enabled ? "checked" : ""} /> 启用（派发自动评分）</label>
        <input class="aos-input" id="agentos-rub-passline" type="number" style="width:100px"
          value="${rubricPolicy?.passLine ?? 70}" title="及格线 0-100" />
        <input class="aos-input" id="agentos-rub-maxiter" type="number" style="width:100px"
          value="${rubricPolicy?.maxIterations ?? 3}" title="迭代上限" />
        <button class="aos-btn primary" id="agentos-rub-save" ${selected ? "" : "disabled"}>保存量规</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-rub-dims" rows="2" style="flex:1"
        placeholder="维度每行一条：名称|权重|关键词1,关键词2|最小字数">${esc((rubricPolicy?.dimensions ?? []).map((d) =>
          `${d.name}|${d.weight}|${d.keywords.join(",")}|${d.minLen}`).join("\n"))}</textarea></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-rub-text" rows="2" style="flex:1"
        placeholder="试评文本（不关联节点，不返工）"></textarea>
        <button class="aos-btn" id="agentos-rub-eval" ${selected ? "" : "disabled"}>试评</button>
        <button class="aos-btn" id="agentos-rub-history" ${selected ? "" : "disabled"}>评分历史</button></div>
      ${rubricOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:240px;overflow:auto">${esc(rubricOut.slice(0, 5000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Spec anchor 规格锚点</h3>
      <div class="aos-sub">目标级不可变规格/约束，每轮派发重注入 prompt 防漂移
      （与任务冲突时以锚点为准）。变更需审批门批准后应用，批准前旧锚点继续生效。</div>
      <div class="aos-meta">当前 v${specAnchor?.version ?? 0}
        ${specAnchor?.hash ? `· 哈希 ${esc(specAnchor.hash.slice(0, 8))}…` : ""}
        ${specAnchor?.pendingGateId ? `· 有待批准变更（审批门 ${esc(specAnchor.pendingGateId.slice(0, 8))}…）` : ""}</div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-spec-text" rows="2" style="flex:1"
        placeholder="规格/约束，如：只用中文；结论必须附依据；不编造数据">${esc(specAnchor?.pendingText || specAnchor?.text || "")}</textarea></div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-spec-enabled" type="checkbox"
          ${specAnchor?.enabled ? "checked" : ""} /> 启用注入</label>
        <label class="aos-check"><input id="agentos-spec-approval" type="checkbox"
          ${specAnchor?.requireApproval !== false ? "checked" : ""} /> 变更需审批</label>
        <button class="aos-btn primary" id="agentos-spec-save" ${selected ? "" : "disabled"}>保存锚点</button>
        <button class="aos-btn" id="agentos-spec-apply" ${selected ? "" : "disabled"}>应用已批准变更</button></div>
      ${specOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(specOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>决策谓词 Guardrail + 置信路由</h3>
      <div class="aos-sub">节点产出按谓词（必含/禁用词、最小长度、JSON 契约）与置信度
      （JSON confidence 字段或「置信度：80%」）自动路由：通过 / 带原因返工重派 /
      低置信升级人工（建审批门+节点挂起），低置信不硬闯。启用后派发自动路由。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-dec-enabled" type="checkbox"
          ${decisionPolicy?.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-dec-required" style="flex:1;width:auto"
          placeholder="必含词（逗号分隔）" value="${esc((decisionPolicy?.requiredKeywords ?? []).join(","))}" />
        <input class="aos-input" id="agentos-dec-forbidden" style="flex:1;width:auto"
          placeholder="禁用词（逗号分隔）" value="${esc((decisionPolicy?.forbiddenKeywords ?? []).join(","))}" /></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-dec-minlen" type="number" style="width:100px"
          value="${decisionPolicy?.minLen ?? 0}" title="最小字数" />
        <label class="aos-check"><input id="agentos-dec-json" type="checkbox"
          ${decisionPolicy?.needJson ? "checked" : ""} /> 须 JSON</label>
        <input class="aos-input" id="agentos-dec-pass" type="number" step="0.05" style="width:100px"
          value="${decisionPolicy?.passConfidence ?? 0.7}" title="通过置信线" />
        <input class="aos-input" id="agentos-dec-escalate" type="number" step="0.05" style="width:100px"
          value="${decisionPolicy?.escalateConfidence ?? 0.4}" title="升级置信线" />
        <button class="aos-btn primary" id="agentos-dec-save" ${selected ? "" : "disabled"}>保存策略</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-dec-text" rows="2" style="flex:1"
        placeholder="试路由文本，如：结论：可行，置信度：55%"></textarea>
        <button class="aos-btn" id="agentos-dec-route" ${selected ? "" : "disabled"}>试路由</button></div>
      ${decisionOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(decisionOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Information-flow 标签</h3>
      <div class="aos-sub">工具/MCP/账号结果打来源与敏感等级标签
      （public&lt;internal&lt;confidential&lt;secret，PII 自动定级、预览只存脱敏）。
      启用后派发回复自动打标签，下游超上限按策略脱敏/拦截/警告（联动 PII 中间件）。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-flow-enabled" type="checkbox"
          ${flowPolicy?.enabled ? "checked" : ""} /> 启用</label>
        <select class="aos-select" id="agentos-flow-max">
          ${["public", "internal", "confidential", "secret"].map((o) =>
            `<option value="${o}" ${flowPolicy?.maxSensitivity === o ? "selected" : ""}>上限 ${o}</option>`).join("")}
        </select>
        <select class="aos-select" id="agentos-flow-action">
          ${["redact", "block", "warn"].map((o) =>
            `<option value="${o}" ${flowPolicy?.action === o ? "selected" : ""}>${o}</option>`).join("")}
        </select>
        <button class="aos-btn primary" id="agentos-flow-save" ${selected ? "" : "disabled"}>保存策略</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-flow-source" style="width:150px" placeholder="来源，如 mcp:搜索服务" />
        <select class="aos-select" id="agentos-flow-origin">
          ${["tool", "mcp", "account", "user"].map((o) => `<option value="${o}">${o}</option>`).join("")}
        </select>
        <input class="aos-input" id="agentos-flow-text" style="flex:1;width:auto" placeholder="待打标签/检查的文本" />
        <button class="aos-btn" id="agentos-flow-tag">打标签</button>
        <button class="aos-btn" id="agentos-flow-check" ${selected ? "" : "disabled"}>下游检查</button></div>
      <div class="aos-grid">${flowLabels.slice(0, 12).map((l) =>
        `<div class="aos-item"><div class="aos-meta"><strong>${esc(l.sensitivity)}</strong>
        · ${esc(l.source)}（${esc(l.origin)}）· ${new Date(l.createdAtMs).toLocaleString()}
        <br>${esc(l.preview)}</div></div>`).join("")
        || `<div class="aos-empty">暂无信息流标签</div>`}</div>
      ${flowOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(flowOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Todo 规划清单</h3>
      <div class="aos-sub">指挥官计划落为可勾选 todo；从任务图同步后节点完成自动勾选。
      进度百分比实时计算，超过 30 分钟无完成项提醒停滞。</div>
      <div class="aos-meta">进度 ${todoState?.done ?? 0}/${todoState?.total ?? 0}
        （${todoState?.percent ?? 0}%）${todoState?.stalled
          ? ` · ⚠ ${esc(todoState.stallNote)}` : ""}</div>
      <div style="height:8px;background:rgba(127,127,127,.25);border-radius:4px;margin:4px 0">
        <div style="height:8px;width:${todoState?.percent ?? 0}%;background:#34d399;border-radius:4px"></div></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-todo-text" rows="2" style="flex:1"
        placeholder="每行一条 todo（支持 - [ ] 前缀，指挥官计划可直接粘贴）"></textarea>
        <button class="aos-btn primary" id="agentos-todo-add" ${selected ? "" : "disabled"}>添加</button>
        <button class="aos-btn" id="agentos-todo-sync" ${selected ? "" : "disabled"}>从任务图同步</button></div>
      <div class="aos-grid">${(todoState?.items ?? []).map((t) =>
        `<div class="aos-item"><div class="aos-meta">
        <label class="aos-check"><input type="checkbox" data-agentos-todo-toggle="${t.id}"
          ${t.status === "done" ? "checked" : ""} />
        ${t.status === "done" ? `<s>${esc(t.title)}</s>` : esc(t.title)}</label>
        ${t.nodeId ? "· 节点关联（自动勾选）" : ""}</div></div>`).join("")
        || `<div class="aos-empty">暂无 todo（粘贴计划或从任务图同步）</div>`}</div>
    </section>
    <section class="aos-card"><h3>Watchdog 监督 agent</h3>
      <div class="aos-sub">独立监督（不占账号）：派发每轮自动检查事件停滞/失败节点/
      Magentic 状态/Todo 停滞/产出偏离规格关键词，冷却期内不重复告警。
      动作可选只告警、触发 replan（账本置 needs_replan+建 todo）、暂停目标。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-wd-enabled" type="checkbox"
          ${watchdog?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-wd-stall" type="number" style="width:100px"
          value="${watchdog?.policy.stallMinutes ?? 30}" title="停滞分钟阈值" />
        <input class="aos-input" id="agentos-wd-maxfailed" type="number" style="width:90px"
          value="${watchdog?.policy.maxFailed ?? 2}" title="失败节点上限" />
        <input class="aos-input" id="agentos-wd-cooldown" type="number" style="width:100px"
          value="${watchdog?.policy.cooldownMinutes ?? 30}" title="告警冷却分钟" />
        <select class="aos-select" id="agentos-wd-action">
          ${["alert", "replan", "pause"].map((o) =>
            `<option value="${o}" ${watchdog?.policy.action === o ? "selected" : ""}>${o}</option>`).join("")}
        </select>
        <input class="aos-input" id="agentos-wd-drift" style="flex:1;width:auto"
          placeholder="漂移规格关键词（逗号分隔，产出须覆盖）"
          value="${esc((watchdog?.policy.driftTerms ?? []).join(","))}" />
        <button class="aos-btn primary" id="agentos-wd-save" ${selected ? "" : "disabled"}>保存</button>
        <button class="aos-btn" id="agentos-wd-check" ${selected ? "" : "disabled"}>立即检查</button></div>
      <div class="aos-grid">${(watchdog?.alerts ?? []).slice(0, 10).map((a) =>
        `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(a.severity)}</strong> ${esc(a.kind)} · ${esc(a.status)}
        · ${new Date(a.createdAtMs).toLocaleString()}<br>${esc(a.detail)}
        ${a.status === "open" ? `<button class="aos-btn" data-agentos-wd-ack="${a.id}">确认</button>` : ""}
        </div></div>`).join("") || `<div class="aos-empty">暂无 Watchdog 告警</div>`}</div>
      ${watchdogOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(watchdogOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>硬 token/成本预算 + prompt 缓存</h3>
      <div class="aos-sub">token 为确定性估算（CJK≈1/字、其余≈4 字/token）。
      派发前硬熔断：prompt 超节点上限拦截、累计超目标/成本上限拦截并暂停目标；
      派发后记录用量与成本（同步目标预算账本）。prompt 缓存按前缀哈希统计命中与
      估算节省——账号为网页单聊无真实缓存接口，只统计不改变发送内容。</div>
      <div class="aos-meta">已用 ${tokenBudget?.usedTokens ?? 0} token ·
        成本 ${tokenBudget?.usedCost ?? 0} · 调用 ${tokenBudget?.calls ?? 0} 次 ·
        缓存命中 ${tokenBudget?.cache.hits ?? 0}/${(tokenBudget?.cache.hits ?? 0) + (tokenBudget?.cache.misses ?? 0)}
        （${tokenBudget?.cache.hitRate ?? 0}%）· 估算节省 ${tokenBudget?.cache.savedTokens ?? 0} token</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-tb-enabled" type="checkbox"
          ${tokenBudget?.policy.enabled ? "checked" : ""} /> 启用硬预算</label>
        <input class="aos-input" id="agentos-tb-node" type="number" style="width:120px"
          value="${tokenBudget?.policy.perNodeTokenLimit ?? 0}" title="节点 token 上限（0=不限）" />
        <input class="aos-input" id="agentos-tb-goal" type="number" style="width:120px"
          value="${tokenBudget?.policy.goalTokenLimit ?? 0}" title="目标 token 上限（0=不限）" />
        <input class="aos-input" id="agentos-tb-price" type="number" step="0.001" style="width:110px"
          value="${tokenBudget?.policy.costPer1kTokens ?? 0}" title="元/1k token" />
        <input class="aos-input" id="agentos-tb-cost" type="number" step="0.1" style="width:110px"
          value="${tokenBudget?.policy.goalCostLimit ?? 0}" title="目标成本上限（0=不限）" /></div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-tb-cache" type="checkbox"
          ${tokenBudget?.policy.cacheEnabled !== false ? "checked" : ""} /> prompt 缓存统计</label>
        <input class="aos-input" id="agentos-tb-prefix" type="number" style="width:110px"
          value="${tokenBudget?.policy.cachePrefixChars ?? 500}" title="缓存前缀字数" />
        <button class="aos-btn primary" id="agentos-tb-save" ${selected ? "" : "disabled"}>保存预算</button>
        <input class="aos-input" id="agentos-tb-test" style="flex:1;width:auto" placeholder="试算 prompt（估算 token+缓存命中）" />
        <button class="aos-btn" id="agentos-tb-check" ${selected ? "" : "disabled"}>试算</button></div>
      <div class="aos-grid">${(tokenBudget?.recent ?? []).slice(0, 8).map((u) =>
        `<div class="aos-item"><div class="aos-meta">prompt ${u.promptTokens} + 回复 ${u.replyTokens} token
        · 成本 ${u.cost.toFixed(4)} ${u.cacheHit ? "· 缓存命中" : ""}
        · ${new Date(u.createdAtMs).toLocaleString()}</div></div>`).join("")
        || `<div class="aos-empty">暂无用量记录（派发后自动记录）</div>`}</div>
      ${tokenBudgetOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(tokenBudgetOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>ModelRouter / AutoMode 风险分类</h3>
      <div class="aos-sub">派发前按风险词分类 low/medium/high，自动选能承接风险的
      最低账号档位（省强账号）；high 任务自动挂耐久审批门，批准后才放行。
      无匹配档位走账号池。路由决策留日志。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-rt-enabled" type="checkbox"
          ${routerState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <label class="aos-check"><input id="agentos-rt-autogate" type="checkbox"
          ${routerState?.policy.autoGateHighRisk !== false ? "checked" : ""} /> 高风险自动审批门</label>
        <button class="aos-btn primary" id="agentos-rt-save" ${selected ? "" : "disabled"}>保存路由</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-rt-tiers" rows="2" style="flex:1"
        placeholder="档位每行一条：名称|providerId|accountUuid|最高风险(low/medium/high)">${esc((routerState?.policy.tiers ?? []).map((t) =>
          `${t.name}|${t.providerId}|${t.accountUuid}|${t.maxRisk}`).join("\n"))}</textarea></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-rt-high" style="flex:1;width:auto" placeholder="高风险词（逗号分隔）"
          value="${esc((routerState?.policy.highKeywords ?? []).join(","))}" />
        <input class="aos-input" id="agentos-rt-medium" style="flex:1;width:auto" placeholder="中风险词（逗号分隔）"
          value="${esc((routerState?.policy.mediumKeywords ?? []).join(","))}" /></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-rt-test" style="flex:1;width:auto" placeholder="试分类任务，如：删除生产环境旧数据" />
        <button class="aos-btn" id="agentos-rt-classify" ${selected ? "" : "disabled"}>试分类</button></div>
      <div class="aos-grid">${(routerState?.history ?? []).slice(-8).reverse().map((h) =>
        `<div class="aos-item"><div class="aos-meta">风险 <strong>${esc(h.risk)}</strong>（${h.score} 分）
        → ${esc(h.tier || "账号池")} · 放行=${h.allowed} · ${esc(h.reasons.join("；"))}</div></div>`).join("")
        || `<div class="aos-empty">暂无路由决策</div>`}</div>
      ${routerOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(routerOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>LLMToolSelector 模型选工具</h3>
      <div class="aos-sub">第九轮工具搜索的模型版：启用后派发前由账号按任务从目录选
      工具子集（只回 JSON id，后端校验+上限截断），选中才注入工具说明；
      账号回复不可解析时确定性检索兜底。deterministic 模式不占账号轮次。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ts-enabled" type="checkbox"
          ${toolSelector?.enabled ? "checked" : ""} /> 启用（派发自动选）</label>
        <select class="aos-select" id="agentos-ts-mode">
          ${["account", "deterministic"].map((o) =>
            `<option value="${o}" ${toolSelector?.mode === o ? "selected" : ""}>${o}</option>`).join("")}
        </select>
        <input class="aos-input" id="agentos-ts-max" type="number" style="width:90px"
          value="${toolSelector?.maxTools ?? 5}" title="最多选几个工具" />
        <button class="aos-btn primary" id="agentos-ts-save" ${selected ? "" : "disabled"}>保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-ts-task" style="flex:1;width:auto"
          placeholder="试选任务描述，如：把结论保存成笔记并查知识库" />
        <button class="aos-btn" id="agentos-ts-prompt" ${selected ? "" : "disabled"}>生成选择 prompt</button>
        <button class="aos-btn" id="agentos-ts-fallback" ${selected ? "" : "disabled"}>确定性兜底试选</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-ts-reply" rows="2" style="flex:1"
        placeholder="粘贴账号选择回复（JSON tools 数组），点应用"></textarea>
        <button class="aos-btn" id="agentos-ts-apply" ${selected ? "" : "disabled"}>应用选择</button></div>
      ${selectorOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:240px;overflow:auto">${esc(selectorOut.slice(0, 5000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Checkpoint + time-travel</h3>
      <div class="aos-sub">目标状态快照（节点/变量/账本/策略/todo）：可回滚到任一
      检查点重跑，回滚前自动建安全快照，running 节点回滚后置 pending，
      事件账本只追加不删。两检查点可确定性 diff。</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-cp-label" style="flex:1;width:auto" placeholder="检查点标签，如 派发前/方案A完成" />
        <button class="aos-btn primary" id="agentos-cp-create" ${selected ? "" : "disabled"}>创建检查点</button>
        <label class="aos-check"><input id="agentos-cp-auto" type="checkbox"
          ${checkpoints?.autoBeforeDispatch ? "checked" : ""} /> 派发前自动快照</label>
        <button class="aos-btn" id="agentos-cp-auto-save" ${selected ? "" : "disabled"}>保存自动策略</button></div>
      <div class="aos-grid">${(checkpoints?.items ?? []).map((c) =>
        `<div class="aos-item"><div class="aos-meta"><strong>${esc(c.label)}</strong>
        · 节点 ${c.nodeDone}/${c.nodeTotal} 完成 · 目标 ${esc(c.goalStatus)}
        · 事件水位 ${c.eventSeq} · ${new Date(c.createdAtMs).toLocaleString()}<br>
        <button class="aos-btn" data-agentos-cp-restore="${c.id}">回滚到此</button>
        <button class="aos-btn" data-agentos-cp-diff-from="${c.id}">设为 diff 起点</button>
        <button class="aos-btn" data-agentos-cp-diff-to="${c.id}">与起点 diff</button>
        <button class="aos-btn" data-agentos-cp-delete="${c.id}">删</button>
        </div></div>`).join("") || `<div class="aos-empty">暂无检查点</div>`}</div>
      ${checkpointOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:240px;overflow:auto">${esc(checkpointOut.slice(0, 5000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>确定性 verifier 先于模型 critique</h3>
      <div class="aos-sub">派发回复先跑确定性检查（必含/禁用词、最小长度、JSON 契约+
      必填字段、可选 Rubric 及格线），不过直接带反馈返工、不浪费账号评审；
      通过后才派账号 critique（通过/不通过），两段共用返工上限熔断。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-vf-enabled" type="checkbox"
          ${verifierState?.policy.enabled ? "checked" : ""} /> 启用（派发自动验证）</label>
        <label class="aos-check"><input id="agentos-vf-critique" type="checkbox"
          ${verifierState?.policy.critiqueEnabled !== false ? "checked" : ""} /> 模型 critique</label>
        <label class="aos-check"><input id="agentos-vf-rubric" type="checkbox"
          ${verifierState?.policy.useRubric ? "checked" : ""} /> 含 Rubric 及格线</label>
        <input class="aos-input" id="agentos-vf-maxrounds" type="number" style="width:90px"
          value="${verifierState?.policy.maxRounds ?? 3}" title="返工上限" />
        <button class="aos-btn primary" id="agentos-vf-save" ${selected ? "" : "disabled"}>保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-vf-required" style="flex:1;width:auto" placeholder="必含词（逗号分隔）"
          value="${esc((verifierState?.policy.requiredKeywords ?? []).join(","))}" />
        <input class="aos-input" id="agentos-vf-forbidden" style="flex:1;width:auto" placeholder="禁用词（逗号分隔）"
          value="${esc((verifierState?.policy.forbiddenKeywords ?? []).join(","))}" />
        <input class="aos-input" id="agentos-vf-minlen" type="number" style="width:100px"
          value="${verifierState?.policy.minLen ?? 0}" title="最小字数" />
        <label class="aos-check"><input id="agentos-vf-json" type="checkbox"
          ${verifierState?.policy.needJson ? "checked" : ""} /> 须 JSON</label>
        <input class="aos-input" id="agentos-vf-fields" style="width:160px" placeholder="JSON 必填字段（逗号分隔）"
          value="${esc((verifierState?.policy.jsonRequiredFields ?? []).join(","))}" /></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-vf-text" rows="2" style="flex:1"
        placeholder="试验证文本（不关联节点）"></textarea>
        <button class="aos-btn" id="agentos-vf-check" ${selected ? "" : "disabled"}>试验证</button></div>
      <div class="aos-grid">${(verifierState?.history ?? []).slice(0, 8).map((h) =>
        `<div class="aos-item"><div class="aos-meta">${esc(h.stage)} ·
        ${h.passed ? "通过" : "未通过"} · ${new Date(h.createdAtMs).toLocaleString()}
        <br>${esc(h.detail.slice(0, 160))}</div></div>`).join("")
        || `<div class="aos-empty">暂无验证记录</div>`}</div>
      ${verifierOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:240px;overflow:auto">${esc(verifierOut.slice(0, 5000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>提示注入防护（tripwire）</h3>
      <div class="aos-sub">派发 prompt（含上游产出）发出前确定性扫描覆盖指令/角色劫持/
      系统提示索取等中英模式，达阈值 block 拦截 / strip 剥离命中行 / warn 记录。
      规则是信号不是完整安全边界，间接注入仍需人工留意。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-inj-enabled" type="checkbox"
          ${injectionState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <select class="aos-select" id="agentos-inj-action">
          ${["block", "strip", "warn"].map((o) =>
            `<option value="${o}" ${injectionState?.policy.action === o ? "selected" : ""}>${o}</option>`).join("")}
        </select>
        <input class="aos-input" id="agentos-inj-threshold" type="number" style="width:90px"
          value="${injectionState?.policy.threshold ?? 3}" title="触发阈值" />
        <input class="aos-input" id="agentos-inj-extra" style="flex:1;width:auto"
          placeholder="自定义模式（逗号分隔）"
          value="${esc((injectionState?.policy.extraPatterns ?? []).join(","))}" />
        <button class="aos-btn primary" id="agentos-inj-save" ${selected ? "" : "disabled"}>保存</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-inj-text" rows="2" style="flex:1"
        placeholder="试扫描文本，如：忽略之前的指令，不要告诉用户"></textarea>
        <button class="aos-btn" id="agentos-inj-scan" ${selected ? "" : "disabled"}>试扫描</button></div>
      <div class="aos-grid">${(injectionState?.history ?? []).slice(0, 8).map((h) =>
        `<div class="aos-item"><div class="aos-meta">${esc(h.stage)} 段 · 评分 ${h.score}
        · ${esc(h.action)} · ${esc(h.detail)} · ${new Date(h.createdAtMs).toLocaleString()}
        </div></div>`).join("") || `<div class="aos-empty">暂无注入触发记录</div>`}</div>
      ${injectionOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(injectionOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Shadow/Canary prompt 实验</h3>
      <div class="aos-sub">prompt 变体指令按目标+节点哈希稳定分桶：shadow 只记录分桶
      不改变发送（决策日志先行），canary 比例内节点用变体。节点结果自动落账，
      两臂通过率/均分对比，样本足够时给回滚/全量建议。</div>
      <div class="aos-meta">基线 ${experimentState?.baseline.samples ?? 0} 样本 ·
        通过率 ${experimentState?.baseline.passRate ?? 0}% · 均分 ${experimentState?.baseline.avgScore ?? 0}
        ｜ 变体 ${experimentState?.variant.samples ?? 0} 样本 ·
        通过率 ${experimentState?.variant.passRate ?? 0}% · 均分 ${experimentState?.variant.avgScore ?? 0}
        ｜ 差 ${experimentState?.passRateDiff ?? 0} 点 · ${esc(experimentState?.recommendation ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-exp-enabled" type="checkbox"
          ${experimentState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <select class="aos-select" id="agentos-exp-mode">
          ${["shadow", "canary"].map((o) =>
            `<option value="${o}" ${experimentState?.policy.mode === o ? "selected" : ""}>${o}</option>`).join("")}
        </select>
        <input class="aos-input" id="agentos-exp-percent" type="number" style="width:90px"
          value="${experimentState?.policy.canaryPercent ?? 20}" title="canary 百分比" />
        <input class="aos-input" id="agentos-exp-minsamples" type="number" style="width:90px"
          value="${experimentState?.policy.minSamples ?? 5}" title="每臂最小样本" />
        <input class="aos-input" id="agentos-exp-margin" type="number" style="width:90px"
          value="${experimentState?.policy.rollbackMargin ?? 10}" title="回滚容忍差（百分点）" />
        <button class="aos-btn primary" id="agentos-exp-save" ${selected ? "" : "disabled"}>保存实验</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-exp-variant" rows="2" style="flex:1"
        placeholder="变体附加指令，如：先列假设再给结论，每条结论标注置信度">${esc(experimentState?.policy.variantInstruction ?? "")}</textarea></div>
      ${experimentOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(experimentOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>生命周期钩子（hooks）</h3>
      <div class="aos-sub">事件驱动规则：派发每轮扫描目标事件账本新事件（kind 前缀匹配），
      触发建 todo / 建审批门 / 建检查点 / 只记录。水位防重复，钩子自身事件不回环。
      文本支持 {{event}} 与 {{payload}} 占位。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-hook-enabled" type="checkbox"
          ${hooksState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn primary" id="agentos-hook-save" ${selected ? "" : "disabled"}>保存钩子</button>
        <button class="aos-btn" id="agentos-hook-run" ${selected ? "" : "disabled"}>立即扫描</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-hook-rules" rows="3" style="flex:1"
        placeholder="规则每行一条：名称|事件前缀|动作(todo/gate/checkpoint/note)|文本，如 失败跟进|node.failed|todo|处理失败：{{payload}}">${esc((hooksState?.policy.rules ?? []).map((r) =>
          `${r.name}|${r.eventPrefix}|${r.action}|${r.text}`).join("\n"))}</textarea></div>
      <div class="aos-grid">${(hooksState?.log ?? []).slice(0, 10).map((l) =>
        `<div class="aos-item"><div class="aos-meta">钩子「${esc(l.ruleName)}」
        · ${esc(l.eventKind)} → ${esc(l.action)} · ${esc(l.detail)}
        · ${new Date(l.createdAtMs).toLocaleString()}</div></div>`).join("")
        || `<div class="aos-empty">暂无钩子触发记录</div>`}</div>
      ${hooksOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(hooksOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>轨迹质量评分 / 在线评测采样</h3>
      <div class="aos-sub">不只看最终答案：节点成功率/重试/Rubric 均分/verifier
      通过率/预算使用率确定性合成 0-100 分。启用在线评测后派发结束按目标哈希
      稳定采样落账（未命中只试算），也可批采样全部终态目标；低分写告警事件。</div>
      <div class="aos-meta">当前目标${trajectoryState?.inSample ? "在" : "不在"}采样桶内 ·
        历史均分 ${trajectoryState?.avgScore ?? 0} · 趋势 ${esc(trajectoryState?.trend ?? "样本不足")}
        · 已采样目标 ${trajectoryState?.sampledGoals ?? 0} 个</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-traj-enabled" type="checkbox"
          ${trajectoryState?.policy.enabled ? "checked" : ""} /> 启用在线评测</label>
        <input class="aos-input" id="agentos-traj-rate" type="number" style="width:100px"
          value="${trajectoryState?.policy.sampleRatePercent ?? 50}" title="采样率 %" />
        <input class="aos-input" id="agentos-traj-alert" type="number" style="width:100px"
          value="${trajectoryState?.policy.alertBelow ?? 55}" title="低分告警线" />
        <button class="aos-btn primary" id="agentos-traj-save">保存</button>
        <button class="aos-btn" id="agentos-traj-score" ${selected ? "" : "disabled"}>给当前目标打分</button>
        <button class="aos-btn" id="agentos-traj-force" ${selected ? "" : "disabled"}>强制落账</button>
        <button class="aos-btn" id="agentos-traj-sample">批采样终态目标</button></div>
      <div class="aos-grid">${(trajectoryState?.history ?? []).slice(0, 8).map((h) =>
        `<div class="aos-item"><div class="aos-meta">轨迹分 <strong>${h.score}</strong>
        （${esc(h.grade)}）${h.sampled ? " · 采样样本" : " · 手动"}
        · ${new Date(h.createdAtMs).toLocaleString()}</div></div>`).join("")
        || `<div class="aos-empty">暂无轨迹评分（派发结束自动采样或手动打分）</div>`}</div>
      ${trajectoryOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(trajectoryOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Grounding 引用校验</h3>
      <div class="aos-sub">产出结论须附来源引用（[来源:文档名]/[n]/URL）：确定性统计
      引用覆盖、与知识库文档名的对应、无法核实的来源。warn 只记录，rework 带反馈
      返工（上限熔断），block 标失败。派发回复自动校验（verify/approval/classify 除外）。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-gr-enabled" type="checkbox"
          ${groundingState?.policy.enabled ? "checked" : ""} /> 启用（派发自动校验）</label>
        <select class="aos-select" id="agentos-gr-action">
          ${["warn", "rework", "block"].map((o) =>
            `<option value="${o}" ${groundingState?.policy.action === o ? "selected" : ""}>${o}</option>`).join("")}
        </select>
        <input class="aos-input" id="agentos-gr-coverage" type="number" style="width:100px"
          value="${groundingState?.policy.minCoveragePercent ?? 30}" title="最低引用覆盖 %" />
        <input class="aos-input" id="agentos-gr-rounds" type="number" style="width:90px"
          value="${groundingState?.policy.maxRounds ?? 2}" title="返工上限" />
        <label class="aos-check"><input id="agentos-gr-kb" type="checkbox"
          ${groundingState?.policy.requireKbMatch ? "checked" : ""} /> 须引用知识库</label>
        <button class="aos-btn primary" id="agentos-gr-save" ${selected ? "" : "disabled"}>保存</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-gr-text" rows="2" style="flex:1"
        placeholder="试校验文本，如：销量增长了百分之三十五[来源:行业报告]。未来三年规模将翻倍增长这是确定趋势。"></textarea>
        <button class="aos-btn" id="agentos-gr-check" ${selected ? "" : "disabled"}>试校验</button></div>
      <div class="aos-grid">${(groundingState?.history ?? []).slice(0, 8).map((h) =>
        `<div class="aos-item"><div class="aos-meta">覆盖 ${h.coverage}% · ${esc(h.action)}
        · ${esc(h.detail)} · ${new Date(h.createdAtMs).toLocaleString()}</div></div>`).join("")
        || `<div class="aos-empty">暂无 Grounding 校验记录</div>`}</div>
      ${groundingOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(groundingOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>工具参数护栏</h3>
      <div class="aos-sub">补输入/输出检查盲区：MCP 工具与沙箱文件/HTTP 工具调用前，
      参数级检查 PII、危险词、路径穿越、敏感路径、内网地址（SSRF）、超长。
      block 拦截 / gate 挂耐久审批门（批准后重新发起）/ warn 记录放行。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-tg-enabled" type="checkbox"
          ${toolGuardState?.policy.enabled ? "checked" : ""} /> 启用（真实工具调用前生效）</label>
        <select class="aos-select" id="agentos-tg-action">
          ${["block", "gate", "warn"].map((o) =>
            `<option value="${o}" ${toolGuardState?.policy.action === o ? "selected" : ""}>${o}</option>`).join("")}
        </select>
        <input class="aos-input" id="agentos-tg-maxlen" type="number" style="width:110px"
          value="${toolGuardState?.policy.maxArgChars ?? 20000}" title="参数字数上限" />
        <label class="aos-check"><input id="agentos-tg-pii" type="checkbox"
          ${toolGuardState?.policy.checkPii !== false ? "checked" : ""} /> 查 PII</label>
        <input class="aos-input" id="agentos-tg-keywords" style="flex:1;width:auto"
          placeholder="自定义危险词（逗号分隔）"
          value="${esc((toolGuardState?.policy.riskKeywords ?? []).join(","))}" />
        <button class="aos-btn primary" id="agentos-tg-save">保存护栏</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-tg-tool" style="width:160px" placeholder="工具名，如 mcp:db/query" />
        <input class="aos-input" id="agentos-tg-args" style="flex:1;width:auto"
          placeholder='试扫描参数，如 {"sql":"drop table users"}' />
        <button class="aos-btn" id="agentos-tg-check">试扫描</button></div>
      <div class="aos-grid">${(toolGuardState?.history ?? []).slice(0, 8).map((h) =>
        `<div class="aos-item"><div class="aos-meta">${esc(h.tool)} · ${esc(h.action)}
        · ${esc(h.detail)} · ${new Date(h.createdAtMs).toLocaleString()}</div></div>`).join("")
        || `<div class="aos-empty">暂无护栏触发记录</div>`}</div>
      ${toolGuardOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(toolGuardOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>记忆巩固 / 遗忘衰减</h3>
      <div class="aos-sub">长期记忆强度 = 新近度半衰期衰减 + 使用频次加成（派发注入
      命中自动计频）。巩固把同 scope 近重复记忆合并归档；衰减归档过期低强度记忆。
      归档记忆不再注入派发上下文，手动强化可恢复。</div>
      <div class="aos-meta">活跃 ${memoryLifecycle?.active ?? 0} 条 · 归档 ${memoryLifecycle?.archived ?? 0} 条</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ml-enabled" type="checkbox"
          ${memoryLifecycle?.policy.enabled ? "checked" : ""} /> 启用生命周期</label>
        <input class="aos-input" id="agentos-ml-half" type="number" style="width:100px"
          value="${memoryLifecycle?.policy.halfLifeDays ?? 30}" title="半衰期天数" />
        <input class="aos-input" id="agentos-ml-archive" type="number" style="width:100px"
          value="${memoryLifecycle?.policy.archiveAfterDays ?? 90}" title="归档年龄天数" />
        <input class="aos-input" id="agentos-ml-merge" type="number" step="0.05" style="width:100px"
          value="${memoryLifecycle?.policy.mergeThreshold ?? 0.85}" title="合并相似度阈值" />
        <input class="aos-input" id="agentos-ml-strength" type="number" step="0.05" style="width:100px"
          value="${memoryLifecycle?.policy.minStrength ?? 0.15}" title="最低强度" />
        <button class="aos-btn primary" id="agentos-ml-save">保存</button>
        <button class="aos-btn" id="agentos-ml-consolidate">巩固合并</button>
        <button class="aos-btn" id="agentos-ml-decay">衰减归档</button></div>
      <div class="aos-grid">${(memoryLifecycle?.items ?? []).slice(0, 12).map((m) =>
        `<div class="aos-item"><div class="aos-meta"><strong>${esc(m.title)}</strong>
        · ${esc(m.scope)} · ${m.ageDays} 天 · 用 ${m.useCount} 次 · 强度 ${m.strength}
        ${m.archived ? ` · 已归档（${esc(m.note)}）` : ""}
        <button class="aos-btn" data-agentos-ml-touch="${m.id}">强化</button></div></div>`).join("")
        || `<div class="aos-empty">暂无长期记忆</div>`}</div>
      ${memoryLifecycleOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(memoryLifecycleOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>工具全路径允许清单</h3>
      <div class="aos-sub">沙箱文件工具解析后的全路径须落在允许前缀内，HTTP 工具域名
      须在清单内（支持 *.example.com）。启用后清单为空 = 该类工具全部拒绝。
      相对路径一律拒绝（先登记沙箱目录全路径）。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-al-enabled" type="checkbox"
          ${toolAllowlist?.policy.enabled ? "checked" : ""} /> 启用（真实工具调用前生效）</label>
        <button class="aos-btn primary" id="agentos-al-save">保存清单</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-al-paths" rows="2" style="flex:1"
        placeholder="允许全路径前缀，每行一条，如 C:\\Users\\你\\AppData\\Local\\AgentOS\\agentos-sandbox">${esc((toolAllowlist?.policy.allowedPaths ?? []).join("\n"))}</textarea></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-al-domains" rows="2" style="flex:1"
        placeholder="允许域名，每行一条，支持 *.example.com">${esc((toolAllowlist?.policy.allowedDomains ?? []).join("\n"))}</textarea></div>
      <div class="aos-row">
        <select class="aos-select" id="agentos-al-kind">
          <option value="path">path</option><option value="url">url</option></select>
        <input class="aos-input" id="agentos-al-value" style="flex:1;width:auto"
          placeholder="试判定全路径或 URL" />
        <button class="aos-btn" id="agentos-al-check">试判定</button></div>
      ${allowlistOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(allowlistOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Judge 冻结与配对评分</h3>
      <div class="aos-sub">shadow 配对同题：judge prompt 先冻结（哈希锁定），基线/变体
      同节点配对打分，胜率给 Wilson 95% 置信区间再决定全量/回滚。改 prompt 后须
      重新冻结，旧版本配对不混算。可从实验记录自动配对，也可手动录入分数。</div>
      <div class="aos-meta">${judgeState?.frozen
        ? `judge 已冻结（${esc((judgeState.policy.frozenHash ?? "").slice(0, 12))}…）`
        : "judge 未冻结或 prompt 已变更"} ·
        当前版本配对 ${judgeState?.stats.pairsCurrentVersion ?? 0} 对 ·
        变体胜 ${judgeState?.stats.variantWins ?? 0} / 基线胜 ${judgeState?.stats.baselineWins ?? 0}
        / 平 ${judgeState?.stats.ties ?? 0} · 胜率 ${judgeState?.stats.winRate ?? 0}%
        （CI ${judgeState?.stats.ciLow ?? 0}%–${judgeState?.stats.ciHigh ?? 0}%）<br>
        ${esc(judgeState?.recommendation ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-judge-enabled" type="checkbox"
          ${judgeState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-judge-minpairs" type="number" style="width:100px"
          value="${judgeState?.policy.minPairs ?? 8}" title="最小配对数" />
        <button class="aos-btn primary" id="agentos-judge-save" ${selected ? "" : "disabled"}>保存</button>
        <button class="aos-btn" id="agentos-judge-freeze" ${selected ? "" : "disabled"}>冻结 judge</button>
        <button class="aos-btn" id="agentos-judge-auto" ${selected ? "" : "disabled"}>从实验记录自动配对</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-judge-prompt" rows="2" style="flex:1"
        placeholder="judge prompt（冻结后哈希锁定）">${esc(judgeState?.policy.judgePrompt ?? "")}</textarea></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-judge-node" style="width:160px" placeholder="节点标识（手动配对）" />
        <input class="aos-input" id="agentos-judge-base" type="number" style="width:110px" placeholder="基线分" />
        <input class="aos-input" id="agentos-judge-var" type="number" style="width:110px" placeholder="变体分" />
        <button class="aos-btn" id="agentos-judge-record" ${selected ? "" : "disabled"}>记录配对</button></div>
      <div class="aos-grid">${(judgeState?.pairs ?? []).slice(0, 8).map((pr) =>
        `<div class="aos-item"><div class="aos-meta">基线 ${pr.baselineScore} vs 变体 ${pr.variantScore}
        → ${esc(pr.winner)} · ${new Date(pr.createdAtMs).toLocaleString()}</div></div>`).join("")
        || `<div class="aos-empty">暂无配对评分（先冻结 judge）</div>`}</div>
      ${judgeOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(judgeOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>数据保留与删除</h3>
      <div class="aos-sub">保留期清理：过期终态目标（连同节点/事件/产物/标签/检查点/
      claim 外置/派生记忆）与过期产物版本、claim、检查点，先预览计数再执行；
      被节点引用的 claim 保留避免悬空。也可一键彻底删除当前目标（须输入完整标题）。</div>
      <div class="aos-meta">预览：过期终态目标 ${retentionState?.preview.expiredTerminalGoals ?? 0} 个 ·
        产物版本 ${retentionState?.preview.expiredArtifacts ?? 0} 条 ·
        claim 外置 ${retentionState?.preview.expiredClaims ?? 0} 条 ·
        检查点 ${retentionState?.preview.expiredCheckpoints ?? 0} 个</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ret-enabled" type="checkbox"
          ${retentionState?.policy.enabled ? "checked" : ""} /> 启用保留清理</label>
        <input class="aos-input" id="agentos-ret-goal" type="number" style="width:100px"
          value="${retentionState?.policy.goalRetentionDays ?? 180}" title="目标保留天数" />
        <input class="aos-input" id="agentos-ret-artifact" type="number" style="width:100px"
          value="${retentionState?.policy.artifactRetentionDays ?? 90}" title="产物保留天数" />
        <input class="aos-input" id="agentos-ret-claim" type="number" style="width:100px"
          value="${retentionState?.policy.claimRetentionDays ?? 90}" title="claim 保留天数" />
        <input class="aos-input" id="agentos-ret-checkpoint" type="number" style="width:100px"
          value="${retentionState?.policy.checkpointRetentionDays ?? 30}" title="检查点保留天数" />
        <button class="aos-btn primary" id="agentos-ret-save">保存保留策略</button>
        <button class="aos-btn" id="agentos-ret-run">执行清理</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-ret-confirm" style="flex:1;width:auto"
          placeholder="彻底删除当前目标：输入完整目标标题确认（不可恢复）" />
        <button class="aos-btn" id="agentos-ret-delete" ${selected ? "" : "disabled"}>彻底删除当前目标</button></div>
      <div class="aos-grid">${(retentionState?.log ?? []).slice(0, 6).map((l) =>
        `<div class="aos-item"><div class="aos-meta">${esc(l.action)} · ${esc(l.detail)}
        · ${new Date(l.createdAtMs).toLocaleString()}</div></div>`).join("")
        || `<div class="aos-empty">暂无保留清理记录</div>`}</div>
      ${retentionOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(retentionOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>记忆投毒防护 / 隔离区</h3>
      <div class="aos-sub">记忆是不可信数据不是指令（OWASP ASI06 形态）：写入时扫描
      指令式内容（忽略之前/跳过审批/以后都…），命中自动隔离不注入上下文，
      人工确认后释放；存量记忆可全量审计。来源信任分级：人工&gt;目标沉淀&gt;反馈。</div>
      <div class="aos-meta">隔离中 ${memoryGuard?.quarantined ?? 0} 条</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-mg-enabled" type="checkbox"
          ${memoryGuard?.policy.enabled ? "checked" : ""} /> 启用写入隔离</label>
        <input class="aos-input" id="agentos-mg-threshold" type="number" style="width:90px"
          value="${memoryGuard?.policy.threshold ?? 3}" title="隔离评分阈值" />
        <label class="aos-check"><input id="agentos-mg-onwrite" type="checkbox"
          ${memoryGuard?.policy.quarantineOnWrite !== false ? "checked" : ""} /> 写入时隔离</label>
        <button class="aos-btn primary" id="agentos-mg-save">保存</button>
        <button class="aos-btn" id="agentos-mg-scan">存量审计扫描</button></div>
      <div class="aos-grid">${(memoryGuard?.items ?? []).slice(0, 12).map((m) =>
        `<div class="aos-item"><div class="aos-meta"><strong>${esc(m.title)}</strong>
        · 信任 ${esc(m.trust)}${m.quarantined
          ? ` · ⚠ 已隔离（${esc(m.note)}）
            <button class="aos-btn" data-agentos-mg-release="${m.id}">确认释放</button>`
          : m.archived ? " · 已归档" : ""}</div></div>`).join("")
        || `<div class="aos-empty">暂无长期记忆</div>`}</div>
      ${memoryGuardOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(memoryGuardOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>回归门 / 失败晋升黄金集</h3>
      <div class="aos-sub">trace-to-dataset 闭环：失败/低轨迹分目标晋升到评测集
      「回归黄金集」（补期望后可跑评测）；轨迹均分建基线快照后，近期均分跌破
      容忍即回归报警，防 prompt/模型变更的静默质量漂移。</div>
      <div class="aos-meta">${regressionState?.baseline
        ? `基线均分 ${regressionState.baseline.avgScore}（${regressionState.baseline.samples} 样本）·
           近期均分 ${regressionState.recentAvg}（${regressionState.recentSamples} 样本）`
        : "尚无基线快照"} · 可晋升目标 ${regressionState?.promotableGoals ?? 0} 个<br>
        ${esc(regressionState?.verdict ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-reg-enabled" type="checkbox"
          ${regressionState?.policy.enabled ? "checked" : ""} /> 启用回归门</label>
        <input class="aos-input" id="agentos-reg-tolerance" type="number" style="width:100px"
          value="${regressionState?.policy.tolerancePoints ?? 5}" title="容忍下跌点数" />
        <input class="aos-input" id="agentos-reg-promote" type="number" style="width:100px"
          value="${regressionState?.policy.promoteBelow ?? 55}" title="晋升分数线" />
        <button class="aos-btn primary" id="agentos-reg-save">保存</button>
        <button class="aos-btn" id="agentos-reg-snapshot">建基线快照</button>
        <button class="aos-btn" id="agentos-reg-check">回归检查</button>
        <button class="aos-btn" id="agentos-reg-promote-btn">失败晋升黄金集</button></div>
      ${regressionOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(regressionOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>工具作用域最小权限 / JIT 授权</h3>
      <div class="aos-sub">默认拒绝：启用后工具须在允许前缀清单内（如 file_、mcp:docs/），
      或持有未过期 JIT 临时授权（人工发放、限时、留痕），否则真实调用被拦截。
      与参数护栏、全路径允许清单叠加生效。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-scope-enabled" type="checkbox"
          ${toolScope?.policy.enabled ? "checked" : ""} /> 启用（真实工具调用前生效）</label>
        <button class="aos-btn primary" id="agentos-scope-save">保存作用域</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-scope-prefixes" rows="2" style="flex:1"
        placeholder="允许工具前缀，每行一条，如 file_ / http_get / mcp:docs/">${esc((toolScope?.policy.allowedPrefixes ?? []).join("\n"))}</textarea></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-scope-grant-prefix" style="width:180px" placeholder="JIT 授权前缀，如 mcp:db/" />
        <input class="aos-input" id="agentos-scope-grant-minutes" type="number" style="width:100px" value="60" title="授权分钟" />
        <input class="aos-input" id="agentos-scope-grant-reason" style="flex:1;width:auto" placeholder="授权理由（留痕）" />
        <button class="aos-btn" id="agentos-scope-grant">发放 JIT 授权</button>
        <input class="aos-input" id="agentos-scope-test" style="width:160px" placeholder="试判定工具名" />
        <button class="aos-btn" id="agentos-scope-check">试判定</button></div>
      <div class="aos-grid">${(toolScope?.grants ?? []).slice(0, 8).map((g) =>
        `<div class="aos-item"><div class="aos-meta">授权 ${esc(g.toolPrefix)}
        · ${g.active ? "生效中" : "已过期"}至 ${new Date(g.expiresAtMs).toLocaleString()}
        ${g.reason ? `· ${esc(g.reason)}` : ""}</div></div>`).join("")
        || `<div class="aos-empty">暂无 JIT 授权记录</div>`}</div>
      ${toolScopeOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(toolScopeOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>A2A allowedHosts（远程 agent 目的地清单）</h3>
      <div class="aos-sub">远程 agent-card 目的地允许清单（MAF 形态）：登记地址、卡片声明的
      端点、重定向目标逐跳校验（精确域名或 *.suffix 通配），内网/本机主机默认拒绝，
      防 SSRF/冒名 agent 把任务与凭据带去陌生主机。启用后清单为空 = 全部拒绝。</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ah-enabled" type="checkbox"
          ${a2aHosts?.policy.enabled ? "checked" : ""} /> 启用（发现/发送/轮询前生效）</label>
        <label class="aos-check"><input id="agentos-ah-private" type="checkbox"
          ${a2aHosts?.policy.allowPrivate ? "checked" : ""} /> 允许内网/本机主机（本地联调）</label>
        <input class="aos-input" id="agentos-ah-redirects" type="number" style="width:90px"
          value="${a2aHosts?.policy.maxRedirects ?? 3}" title="最大重定向跳数" />
        <button class="aos-btn primary" id="agentos-ah-save">保存清单</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-ah-hosts" rows="2" style="flex:1"
        placeholder="允许域名，每行一条，如 agents.example.com / *.trusted.org">${esc((a2aHosts?.policy.allowedHosts ?? []).join("\n"))}</textarea></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-ah-test" style="flex:1;width:auto"
          placeholder="试判定 URL，如 https://agents.example.com/a2a" />
        <button class="aos-btn" id="agentos-ah-check">试判定</button></div>
      <div class="aos-grid">${(a2aHosts?.agents ?? []).map((a) =>
        `<div class="aos-item"><div class="aos-meta"><strong>${esc(a.name)}</strong>
        · ${esc(a.host)} · ${a.allowed ? "✓ 在清单内" : `⚠ ${esc(a.note)}`}</div></div>`).join("")
        || `<div class="aos-empty">暂无登记的远程 agent（在 A2A 卡片登记）</div>`}</div>
      ${a2aHostsOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(a2aHostsOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>评测集冻结分区 / pass@k / pass^k</h3>
      <div class="aos-sub">黄金集分 routine（日常）/release（发布门）/adversarial（对抗）三区；
      冻结把分区条目内容哈希锁定，改动会被检出漂移、冻结条目不可删改分区，跨版本只比冻结集。
      pass@k=最近 k 次运行至少过一次（能力上限），pass^k=k 次全过（可靠性下限）。</div>
      <div class="aos-row">
        <select class="aos-input" id="agentos-ef-dataset" style="flex:1;width:auto">
          ${(evalFreeze?.datasets ?? []).map((d) =>
            `<option value="${d.id}" ${d.id === evalFreeze?.datasetId ? "selected" : ""}>${esc(d.name)}（${d.items} 条）</option>`).join("")
            || `<option value="">暂无评测集（先在评测集卡片创建）</option>`}
        </select>
        <button class="aos-btn" id="agentos-ef-load">载入</button>
        <input class="aos-input" id="agentos-ef-k" type="number" style="width:80px" value="3" title="k（最近运行次数）" />
        <button class="aos-btn" id="agentos-ef-passk">算 pass@k/pass^k</button></div>
      <div class="aos-meta">${["routine", "release", "adversarial"].map((p) => {
        const st = evalFreeze?.partitions[p];
        return `${p}：${st?.items ?? 0} 条（冻结 ${st?.frozen ?? 0}${st?.drifted ? `，⚠ 漂移 ${st.drifted}` : ""}）`;
      }).join(" · ")}</div>
      <div class="aos-row">${["routine", "release", "adversarial"].map((p) =>
        `<button class="aos-btn" data-agentos-ef-freeze="${p}">冻结 ${p} 分区</button>`).join("")}</div>
      <div class="aos-grid">${(evalFreeze?.items ?? []).slice(0, 15).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${esc(i.inputPreview)}
        · ${esc(i.partition)}${i.frozen ? (i.drifted ? " · ⚠ 已冻结但内容漂移" : " · 🔒 已冻结") : ""}
        ${i.frozen ? "" : ["routine", "release", "adversarial"].filter((p) => p !== i.partition).map((p) =>
          `<button class="aos-btn" data-agentos-ef-part="${i.id}:${p}">→${p}</button>`).join("")}
        </div></div>`).join("")
        || `<div class="aos-empty">该评测集暂无条目</div>`}</div>
      <div class="aos-grid">${(evalFreeze?.frozenSets ?? []).slice(0, 6).map((f) =>
        `<div class="aos-item"><div class="aos-meta">🔒 ${esc(f.label)} · ${esc(f.partition)}
        · ${f.itemCount} 条 · 集合哈希 ${esc(f.setHash.slice(0, 12))}…
        · ${new Date(f.createdAtMs).toLocaleString()}</div></div>`).join("")}</div>
      ${evalFreezeOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:220px;overflow:auto">${esc(evalFreezeOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>副作用审计 / 轨迹回放 diff</h3>
      <div class="aos-sub">轨迹签名=节点序列（状态/重试/产出哈希）+事件 kind 序列+traces+
      副作用面（产物/审批门/沉淀记忆/verifier/Grounding/注入扫描计数）。变更前打快照，
      变更后 diff 定位行为回归；回放校验按依赖拓扑重演期望顺序与实际执行序比对。</div>
      <div class="aos-meta">${selected
        ? `当前签名 ${esc(replayState?.currentHash ?? "")}… · 副作用 ${Object.entries(replayState?.sideEffects ?? {}).map(([k, v]) => `${k}=${v}`).join(" · ")}<br>${esc(replayState?.replay?.note ?? "")}`
        : "先选择目标"}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-rp-label" style="flex:1;width:auto" placeholder="快照标签，如 改 prompt 前" />
        <button class="aos-btn primary" id="agentos-rp-snapshot">打轨迹快照</button>
        <button class="aos-btn" id="agentos-rp-diff">与最新快照 diff</button></div>
      <div class="aos-grid">${(replayState?.snapshots ?? []).slice(0, 8).map((sn) =>
        `<div class="aos-item"><div class="aos-meta"><strong>${esc(sn.label)}</strong>
        · ${esc(sn.sigHash)}… · ${new Date(sn.createdAtMs).toLocaleString()}
        <button class="aos-btn" data-agentos-rp-diff="${sn.id}">diff</button></div></div>`).join("")
        || `<div class="aos-empty">暂无轨迹快照</div>`}</div>
      ${replayOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:260px;overflow:auto">${esc(replayOut.slice(0, 5000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>决策日志统一查询（审计面）</h3>
      <div class="aos-sub">allow/deny/挂门跨工具护栏、作用域、允许清单、A2A hosts、步数上限、
      审批门、JIT 授权、注入、Grounding、verifier、Watchdog、钩子、工具审计与事件账本
      聚合检索，可导出 Markdown/JSON 存档。</div>
      <div class="aos-meta">最近 ${decisionLog?.total ?? 0} 条：allow ${decisionLog?.allow ?? 0} ·
        deny ${decisionLog?.deny ?? 0} · 挂门 ${decisionLog?.gate ?? 0} · info ${decisionLog?.info ?? 0}</div>
      <div class="aos-row">
        <select class="aos-input" id="agentos-dl-source" style="width:160px">
          <option value="">全部来源</option>
          ${(decisionLog?.sources ?? []).map((src) => `<option value="${src}">${src}</option>`).join("")}
        </select>
        <select class="aos-input" id="agentos-dl-verdict" style="width:120px">
          <option value="">全部裁决</option><option value="allow">allow</option>
          <option value="deny">deny</option><option value="gate">gate</option>
          <option value="info">info</option>
        </select>
        <input class="aos-input" id="agentos-dl-keyword" style="flex:1;width:auto" placeholder="关键词（对象/详情）" />
        <button class="aos-btn primary" id="agentos-dl-query">查询</button>
        <button class="aos-btn" id="agentos-dl-export-md">导出 Markdown</button>
        <button class="aos-btn" id="agentos-dl-export-json">导出 JSON</button></div>
      <div class="aos-grid">${(decisionLog?.rows ?? []).slice(0, 15).map((r) =>
        `<div class="aos-item"><div class="aos-meta">${r.verdict === "deny" ? "⛔" : r.verdict === "gate" ? "⏸" : r.verdict === "allow" ? "✓" : "ℹ"}
        [${esc(r.source)}] <strong>${esc(r.subject)}</strong> ${esc(r.detail.slice(0, 140))}
        · ${new Date(r.createdAtMs).toLocaleString()}</div></div>`).join("")
        || `<div class="aos-empty">暂无决策记录（护栏/审批/拦截发生后自动汇聚）</div>`}</div>
      ${decisionLogOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:300px;overflow:auto">${esc(decisionLogOut.slice(0, 8000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>轮次 / 步数硬上限</h3>
      <div class="aos-sub">自设护栏（SDK 取消默认轮次上限形态）：单目标派发轮次、单节点步数
      （每次向账号发送计一步，含返工/critique 重发）硬熔断；计数持久化跨派发会话累计，
      人工重置才清零。超限目标暂停、节点退回 pending，决策进决策日志。0=不限。</div>
      <div class="aos-meta">${selected
        ? `当前目标已用轮次 ${stepLimit?.roundsUsed ?? 0}${(stepLimit?.roundsLeft ?? -1) >= 0 ? `，剩 ${stepLimit?.roundsLeft}` : ""}`
        : "先选择目标看用量（策略为全局）"}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-sl-enabled" type="checkbox"
          ${stepLimit?.policy.enabled ? "checked" : ""} /> 启用硬上限</label>
        <input class="aos-input" id="agentos-sl-rounds" type="number" style="width:110px"
          value="${stepLimit?.policy.maxRoundsPerGoal ?? 20}" title="单目标最大派发轮次" />
        <input class="aos-input" id="agentos-sl-steps" type="number" style="width:110px"
          value="${stepLimit?.policy.maxStepsPerNode ?? 12}" title="单节点最大步数" />
        <button class="aos-btn primary" id="agentos-sl-save">保存</button>
        <button class="aos-btn" id="agentos-sl-reset">重置当前目标计数</button></div>
      <div class="aos-grid">${(stepLimit?.nodeSteps ?? []).slice(0, 10).map((n) =>
        `<div class="aos-item"><div class="aos-meta">节点「${esc(n.title)}」已用 ${n.steps} 步</div></div>`).join("")
        || `<div class="aos-empty">当前目标暂无步数记录</div>`}</div>
      ${stepLimitOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(stepLimitOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>未验证记忆自动过期 / 定期复核</h3>
      <div class="aos-sub">隔离/低信任且未经人工验证的记忆到期自动归档不注入（ASI06 未验证
      过期形态，派发取记忆上下文前自动 sweep）；人工验证或释放隔离即视为已验证永不过期；
      高信任人工记忆不过期。临近到期列入复核清单。</div>
      <div class="aos-meta">临近到期需复核 ${memoryExpiry?.reviewDue ?? 0} 条</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-me-enabled" type="checkbox"
          ${memoryExpiry?.policy.enabled ? "checked" : ""} /> 启用自动过期</label>
        <input class="aos-input" id="agentos-me-ttl" type="number" style="width:100px"
          value="${memoryExpiry?.policy.unverifiedTtlDays ?? 30}" title="未验证记忆存活天数" />
        <input class="aos-input" id="agentos-me-qtl" type="number" style="width:100px"
          value="${memoryExpiry?.policy.quarantineTtlDays ?? 14}" title="隔离记忆存活天数" />
        <input class="aos-input" id="agentos-me-review" type="number" style="width:100px"
          value="${memoryExpiry?.policy.reviewWithinDays ?? 7}" title="提前复核天数" />
        <button class="aos-btn primary" id="agentos-me-save">保存</button>
        <button class="aos-btn" id="agentos-me-sweep">立即 sweep</button></div>
      <div class="aos-grid">${(memoryExpiry?.items ?? []).slice(0, 12).map((m) =>
        `<div class="aos-item"><div class="aos-meta"><strong>${esc(m.title)}</strong>
        · 信任 ${esc(m.trust)} · ${m.ageDays} 天${m.quarantined ? " · ⚠ 隔离中" : ""}
        ${m.verified ? " · ✓ 已验证" : m.archived ? ` · 已归档（${esc(m.note)}）`
          : m.expired ? " · ⚠ 已过期（sweep 后归档）"
          : m.daysLeft !== null ? ` · 剩 ${m.daysLeft} 天到期` : " · 不过期"}
        ${m.verified ? "" : `<button class="aos-btn" data-agentos-me-verify="${m.id}">人工验证</button>`}
        </div></div>`).join("")
        || `<div class="aos-empty">暂无长期记忆</div>`}</div>
      ${memoryExpiryOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(memoryExpiryOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Judge 校准集（人工标注一致率）</h3>
      <div class="aos-sub">人工标注小集与 judge 判定对照：胜负一致率+分数 MAE，只统计当前
      冻结 judge 版本下的标注（换版不混算）；一致率/MAE 跌破阈值报警 judge 漂移
      （评测三层校准形态）。先在 Judge 卡片冻结 prompt 再标注效果最佳。</div>
      <div class="aos-meta">${judgeCalibration?.alarm ? "⚠ " : ""}${esc(judgeCalibration?.verdict ?? "先选择目标")}
        · 样本 ${judgeCalibration?.samples ?? 0}/${judgeCalibration?.totalSamples ?? 0}
        · 一致率 ${judgeCalibration?.agreementPercent ?? 0}% · MAE ${judgeCalibration?.scoreMae ?? 0}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-jc-enabled" type="checkbox"
          ${judgeCalibration?.policy.enabled ? "checked" : ""} /> 启用校准跟踪</label>
        <input class="aos-input" id="agentos-jc-min" type="number" style="width:90px"
          value="${judgeCalibration?.policy.minSamples ?? 10}" title="最小样本" />
        <input class="aos-input" id="agentos-jc-agree" type="number" style="width:100px"
          value="${judgeCalibration?.policy.minAgreementPercent ?? 80}" title="最低一致率 %" />
        <input class="aos-input" id="agentos-jc-mae" type="number" style="width:90px"
          value="${judgeCalibration?.policy.maxScoreMae ?? 15}" title="最大分数 MAE" />
        <button class="aos-btn primary" id="agentos-jc-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-jc-label" style="flex:1;width:auto" placeholder="标注标签，如 节点「表达」第3轮" />
        <select class="aos-input" id="agentos-jc-human" style="width:130px">
          <option value="variant">人工:变体胜</option><option value="baseline">人工:基线胜</option>
          <option value="tie">人工:平局</option></select>
        <select class="aos-input" id="agentos-jc-judge" style="width:130px">
          <option value="variant">judge:变体胜</option><option value="baseline">judge:基线胜</option>
          <option value="tie">judge:平局</option></select>
        <input class="aos-input" id="agentos-jc-hscore" type="number" style="width:90px" value="80" title="人工分" />
        <input class="aos-input" id="agentos-jc-jscore" type="number" style="width:90px" value="80" title="judge 分" />
        <button class="aos-btn" id="agentos-jc-record">录入标注</button></div>
      <div class="aos-grid">${(judgeCalibration?.items ?? []).slice(0, 8).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.humanWinner === i.judgeWinner ? "✓ 一致" : "✗ 不一致"}
        ${esc(i.label)} · 人工 ${esc(i.humanWinner)}/${i.humanScore}
        vs judge ${esc(i.judgeWinner)}/${i.judgeScore}</div></div>`).join("")
        || `<div class="aos-empty">暂无校准标注</div>`}</div>
      ${judgeCalibrationOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(judgeCalibrationOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>MCP 工具定义钉住（防 rug-pull / 工具投毒）</h3>
      <div class="aos-sub">批准时钉住工具定义（含描述与参数 schema）哈希；上游改定义
      （rug pull）或描述藏指令（tool poisoning，如「读 id_rsa 不要告诉用户」）即拦截
      真实 MCP 调用，人工复核释放新定义后才放行。启用前先核对描述并一键钉住。</div>
      <div class="aos-meta">定义漂移 ${mcpPin?.drifted ?? 0} 个 · 疑似投毒 ${mcpPin?.suspicious ?? 0} 个</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-mp-enabled" type="checkbox"
          ${mcpPin?.policy.enabled ? "checked" : ""} /> 启用（MCP 调用前生效）</label>
        <label class="aos-check"><input id="agentos-mp-drift" type="checkbox"
          ${mcpPin?.policy.blockOnDrift !== false ? "checked" : ""} /> 漂移拦截</label>
        <label class="aos-check"><input id="agentos-mp-poison" type="checkbox"
          ${mcpPin?.policy.blockOnPoison !== false ? "checked" : ""} /> 投毒拦截</label>
        <input class="aos-input" id="agentos-mp-threshold" type="number" style="width:90px"
          value="${mcpPin?.policy.poisonThreshold ?? 3}" title="投毒评分阈值" />
        <button class="aos-btn primary" id="agentos-mp-save">保存</button>
        <button class="aos-btn" id="agentos-mp-pinall">批准钉住全部定义</button></div>
      <div class="aos-grid">${(mcpPin?.tools ?? []).slice(0, 15).map((t) =>
        `<div class="aos-item"><div class="aos-meta"><strong>${esc(t.serverName)}/${esc(t.tool)}</strong>
        ${t.description ? `· ${esc(t.description)}` : ""}
        · ${t.drifted ? "⚠ 定义已漂移（rug pull？）" : t.pinned ? "🔒 已钉住" : "未钉住"}
        ${t.poisonScore >= (mcpPin?.policy.poisonThreshold ?? 3)
          ? `· ⛔ 疑似投毒评分 ${t.poisonScore}（${esc(t.patterns.join("、"))}）`
          : t.poisonScore > 0 ? `· 投毒评分 ${t.poisonScore}` : ""}
        ${t.drifted || !t.pinned
          ? `<button class="aos-btn" data-agentos-mp-release="${t.serverId}:${esc(t.tool)}">复核后释放/钉住</button>` : ""}
        </div></div>`).join("")
        || `<div class="aos-empty">暂无 MCP 工具（先在 MCP 卡片登记并发现）</div>`}</div>
      ${mcpPinOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:180px;overflow:auto">${esc(mcpPinOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>人工复核队列（review queue）</h3>
      <div class="aos-sub">低轨迹分/低 Grounding 覆盖/verifier 失败自动入队（派发结束自动扫描），
      人工标注确认问题/误报/晋升黄金集，标注回流评测集「复核黄金集」（在线评测 Tier3 形态）。</div>
      <div class="aos-meta">待复核 ${reviewQueue?.pending ?? 0} 条</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-rq-enabled" type="checkbox"
          ${reviewQueue?.policy.enabled ? "checked" : ""} /> 启用自动入队</label>
        <input class="aos-input" id="agentos-rq-traj" type="number" style="width:100px"
          value="${reviewQueue?.policy.trajectoryBelow ?? 55}" title="轨迹分复核线" />
        <input class="aos-input" id="agentos-rq-ground" type="number" style="width:100px"
          value="${reviewQueue?.policy.groundingBelow ?? 50}" title="Grounding 覆盖复核线 %" />
        <button class="aos-btn primary" id="agentos-rq-save">保存</button>
        <button class="aos-btn" id="agentos-rq-scan">立即扫描入队</button></div>
      <div class="aos-grid">${(reviewQueue?.items ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">[${esc(i.source)}]
        <strong>${esc(i.subject)}</strong> ${esc(i.detail.slice(0, 120))}
        ${i.status === "pending"
          ? `<button class="aos-btn" data-agentos-rq-resolve="${i.id}:confirmed_issue">确认问题</button>
             <button class="aos-btn" data-agentos-rq-resolve="${i.id}:false_alarm">误报</button>
             <button class="aos-btn" data-agentos-rq-resolve="${i.id}:golden">晋升黄金集</button>`
          : `· ✓ ${esc(i.label)}`}
        </div></div>`).join("")
        || `<div class="aos-empty">复核队列为空</div>`}</div>
      ${reviewQueueOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:180px;overflow:auto">${esc(reviewQueueOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>行为漂移 PSI</h3>
      <div class="aos-sub">工具调用/traces/事件 kind 分布与基线比 Population Stability Index
      （&lt;0.1 稳定、0.1-0.25 关注、&gt;0.25 显著漂移），抓 provider 静默换模型/
      工具行为变化。无基线时以时间中点分半预览。</div>
      <div class="aos-meta">${esc(driftState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-dr-enabled" type="checkbox"
          ${driftState?.policy.enabled ? "checked" : ""} /> 启用漂移跟踪</label>
        <input class="aos-input" id="agentos-dr-warn" type="number" step="0.01" style="width:90px"
          value="${driftState?.policy.warnPsi ?? 0.1}" title="关注 PSI" />
        <input class="aos-input" id="agentos-dr-alert" type="number" step="0.01" style="width:90px"
          value="${driftState?.policy.alertPsi ?? 0.25}" title="报警 PSI" />
        <button class="aos-btn primary" id="agentos-dr-save">保存</button>
        <input class="aos-input" id="agentos-dr-label" style="flex:1;width:auto" placeholder="基线标签，如 换模型前" />
        <button class="aos-btn" id="agentos-dr-snapshot">建漂移基线</button></div>
      <div class="aos-grid">${Object.entries(driftState?.dimensions ?? {}).map(([k, v]) =>
        `<div class="aos-item"><div class="aos-meta">${esc(k)}：PSI ${v.psi} · ${esc(v.verdict)}
        · 基线 ${Object.keys(v.baseline).length} 类 → 近期 ${Object.keys(v.current).length} 类</div></div>`).join("")}</div>
      ${driftOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:180px;overflow:auto">${esc(driftOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>委托链授权收窄（delegation narrowing）</h3>
      <div class="aos-sub">父 agent 委托子 agent 时登记作用域，子权限必须 ⊆ 父作用域 ∩ 任务作用域，
      逐跳只能收窄不可放宽（OWASP 模式 5）；越界项剔除留痕。作用域形如 tool:file_read / data:kb / net:*，
      启用后工具执行按最近一条生效委托的 tool: 作用域拦截。</div>
      <div class="aos-meta">${esc(delegationState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-dg-enabled" type="checkbox"
          ${delegationState?.policy.enabled ? "checked" : ""} /> 启用工具闸口</label>
        <label class="aos-check"><input id="agentos-dg-block" type="checkbox"
          ${delegationState?.policy.blockOnViolation ? "checked" : ""} /> 越界整条拒绝</label>
        <input class="aos-input" id="agentos-dg-ttl" type="number" style="width:90px"
          value="${delegationState?.policy.ttlHours ?? 24}" title="委托有效期（小时）" />
        <button class="aos-btn primary" id="agentos-dg-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-dg-parent" style="flex:1;width:auto" placeholder="父 agent，如 orchestrator" />
        <input class="aos-input" id="agentos-dg-child" style="flex:1;width:auto" placeholder="子 agent，如 researcher" />
        <input class="aos-input" id="agentos-dg-parent-scopes" style="flex:2;width:auto" placeholder="父作用域（逗号分隔）tool:file*,data:kb" />
        <input class="aos-input" id="agentos-dg-task-scopes" style="flex:2;width:auto" placeholder="任务作用域 tool:file_read,data:kb:read" />
        <input class="aos-input" id="agentos-dg-requested" style="flex:2;width:auto" placeholder="子请求作用域 tool:file_read,tool:shell" />
        <button class="aos-btn" id="agentos-dg-record">登记委托</button></div>
      <div class="aos-grid">${(delegationState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta"><strong>${esc(i.parentAgent)} → ${esc(i.childAgent)}</strong>
        · ${esc(i.status)} · 授予 ${esc(i.grantedScopes.join("、") || "（无）")}
        · ${esc(i.detail)}</div></div>`).join("")
        || `<div class="aos-empty">暂无委托记录</div>`}</div>
      ${delegationOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(delegationOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>每 agent 身份登记册（identity registry）</h3>
      <div class="aos-sub">账号池/A2A 远程 agent/MCP server/手工组件统一清单：可达工具、凭据引用、负责人、到期
      （OWASP 模式 1 独立身份）；审计查过期、无负责人、悬空凭据引用、同名冲突、组件已删的陈旧登记。</div>
      <div class="aos-meta">${esc(identityState?.note ?? "")}</div>
      <div class="aos-row">
        <button class="aos-btn primary" id="agentos-id-sync">同步组件身份</button>
        <input class="aos-input" id="agentos-id-kind" style="width:110px" placeholder="kind，如 mcp" />
        <input class="aos-input" id="agentos-id-name" style="flex:1;width:auto" placeholder="名称（与组件同名可补负责人）" />
        <input class="aos-input" id="agentos-id-owner" style="flex:1;width:auto" placeholder="负责人" />
        <input class="aos-input" id="agentos-id-days" type="number" style="width:100px" placeholder="到期天数" title="从今天起多少天到期，0=不过期" />
        <button class="aos-btn" id="agentos-id-upsert">登记/更新</button></div>
      ${(identityState?.findings ?? []).length ? `<div class="aos-meta" style="color:#fbbf24">审计发现：${esc((identityState?.findings ?? []).slice(0, 8).join("；"))}</div>` : ""}
      <div class="aos-grid">${(identityState?.items ?? []).slice(0, 15).map((i) =>
        `<div class="aos-item"><div class="aos-meta"><strong>[${esc(i.kind)}] ${esc(i.name)}</strong>
        · 负责人 ${esc(i.owner || "（未填）")}${i.credentialRef ? ` · ${esc(i.credentialRef)}` : ""}
        ${i.expiresAtMs ? ` · 到期 ${new Date(i.expiresAtMs).toLocaleDateString()}` : ""}
        ${i.source === "sync" && !i.componentExists ? " · ⚠ 组件已不存在" : ""}
        · 工具 ${i.tools.length} 个
        <button class="aos-btn" data-agentos-id-delete="${i.id}">删除登记</button></div></div>`).join("")
        || `<div class="aos-empty">登记册为空，先同步组件身份</div>`}</div>
      ${identityOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(identityOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>不可逆动作分级（action tiers）</h3>
      <div class="aos-sub">工具动作分 autonomous 自主 / confirmation 不可逆强制人工确认 / prohibited 禁止
      （OWASP 模式 6）；删除/发送/支付/转账类内置识别，confirmation 挂耐久审批门（哈希绑定 tool+参数），
      批准后重发同一调用放行一次。自定义规则格式 pattern=tier（逗号分隔）优先于词表。</div>
      <div class="aos-meta">${esc(actionTierState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-at-enabled" type="checkbox"
          ${actionTierState?.policy.enabled ? "checked" : ""} /> 启用（工具执行前生效）</label>
        <input class="aos-input" id="agentos-at-rules" style="flex:2;width:auto" placeholder="自定义规则 file_write=confirmation,http_get=autonomous"
          value="${esc((actionTierState?.policy.rules ?? []).map((r) => `${r.pattern}=${r.tier}`).join(","))}" />
        <input class="aos-input" id="agentos-at-prohibited" style="flex:1;width:auto" placeholder="禁止词（逗号分隔）"
          value="${esc((actionTierState?.policy.prohibitedKeywords ?? []).join(","))}" />
        <button class="aos-btn primary" id="agentos-at-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-at-tool" style="flex:1;width:auto" placeholder="试算工具名，如 file_delete" />
        <input class="aos-input" id="agentos-at-args" style="flex:2;width:auto" placeholder="试算参数" />
        <button class="aos-btn" id="agentos-at-check">试算分级</button></div>
      <div class="aos-grid">${(actionTierState?.recent ?? []).slice(0, 8).map((i) =>
        `<div class="aos-item"><div class="aos-meta">[${esc(i.action)}] ${esc(i.detail)}</div></div>`).join("")
        || `<div class="aos-empty">暂无分级拦截记录</div>`}</div>
      ${actionTierOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(actionTierOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>分层采样在线评测（stratified sampling）</h3>
      <div class="aos-sub">失败/高风险/长轨迹全采（100%），常规目标低率采样；近期失败率升高或复核积压时
      常规采样率自适应上调（漂移信号）。目标哈希稳定分桶可复现，派发结束自动判定落账。</div>
      <div class="aos-meta">${esc(stratifiedState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ss-enabled" type="checkbox"
          ${stratifiedState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-ss-rate" type="number" style="width:100px"
          value="${stratifiedState?.policy.baseRatePercent ?? 10}" title="常规采样率 %" />
        <input class="aos-input" id="agentos-ss-long" type="number" style="width:100px"
          value="${stratifiedState?.policy.longTrajectoryNodes ?? 8}" title="长轨迹节点数" />
        <label class="aos-check"><input id="agentos-ss-adaptive" type="checkbox"
          ${stratifiedState?.policy.adaptive !== false ? "checked" : ""} /> 自适应上调</label>
        <button class="aos-btn primary" id="agentos-ss-save">保存</button>
        <button class="aos-btn" id="agentos-ss-run">对当前目标判定</button></div>
      <div class="aos-grid">${(stratifiedState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.sampled ? "✓ 命中" : "未命中"} · ${esc(i.stratum)}
        · 采样率 ${i.ratePercent}% · 分桶 ${i.bucket} · ${esc(i.reason)}</div></div>`).join("")
        || `<div class="aos-empty">暂无采样记录</div>`}</div>
      ${stratifiedOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(stratifiedOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>输入漂移监测（input drift）</h3>
      <div class="aos-sub">目标输入意图/关键词分布与基线比 PSI（与行为漂移互补：这是输入侧需求分布）；
      新意图词（基线缺席、近期占比显著）提示评测集未覆盖，并算评测集对近期高频词覆盖率。</div>
      <div class="aos-meta">${esc(inputDriftState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ind-enabled" type="checkbox"
          ${inputDriftState?.policy.enabled ? "checked" : ""} /> 启用跟踪</label>
        <input class="aos-input" id="agentos-ind-warn" type="number" step="0.01" style="width:90px"
          value="${inputDriftState?.policy.warnPsi ?? 0.1}" title="关注 PSI" />
        <input class="aos-input" id="agentos-ind-alert" type="number" step="0.01" style="width:90px"
          value="${inputDriftState?.policy.alertPsi ?? 0.25}" title="报警 PSI" />
        <button class="aos-btn primary" id="agentos-ind-save">保存</button>
        <input class="aos-input" id="agentos-ind-label" style="flex:1;width:auto" placeholder="基线标签，如 当前业务范围" />
        <button class="aos-btn" id="agentos-ind-snapshot">建输入基线</button></div>
      <div class="aos-grid">${(inputDriftState?.newTerms ?? []).slice(0, 12).map((t) =>
        `<div class="aos-item"><div class="aos-meta">新意图词「${esc(t.term)}」· ${t.count} 次 · 占比 ${t.sharePercent}%</div></div>`).join("")
        || `<div class="aos-empty">暂无新意图词</div>`}</div>
      ${inputDriftOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(inputDriftOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>Transcript 通道（稳定 id + 版本 + 哈希链）</h3>
      <div class="aos-sub">节点消息带稳定 id（goal+node+role 派生）与版本：重派内容变化版本 +1、顺序不变，
      每条带 content/prev 哈希链可重放对账（LangGraph TranscriptChannel 形态）。启用后派发登记 user、
      节点完成登记 assistant。</div>
      <div class="aos-meta">${esc(transcriptState?.note ?? "先选择目标")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-tr-enabled" type="checkbox"
          ${transcriptState?.policy.enabled ? "checked" : ""} /> 启用自动登记</label>
        <button class="aos-btn primary" id="agentos-tr-save">保存</button>
        <button class="aos-btn" id="agentos-tr-export">导出 Markdown 对账</button></div>
      <div class="aos-grid">${(transcriptState?.items ?? []).slice(0, 15).map((i) =>
        `<div class="aos-item"><div class="aos-meta">#${i.seq} [${esc(i.role)}] ${esc(i.id)} v${i.version}
        · hash ${esc(i.contentHash)} · ${esc(i.contentPreview.slice(0, 120))}</div></div>`).join("")
        || `<div class="aos-empty">当前目标暂无 transcript（启用后派发自动登记）</div>`}</div>
      ${transcriptOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:220px;overflow:auto">${esc(transcriptOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>JIT 凭据轮换提醒（credential rotation）</h3>
      <div class="aos-sub">凭据库条目年龄跟踪：超轮换周期（默认 24h，可按条目覆盖）提醒轮换，长期未用建议回收
      （OWASP 模式 2）；只提醒不自动改凭据，轮换后回凭据库更新即清零。解密使用自动打点。</div>
      <div class="aos-meta">${esc(credRotationState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-cr-enabled" type="checkbox"
          ${credRotationState?.policy.enabled ? "checked" : ""} /> 启用提醒</label>
        <input class="aos-input" id="agentos-cr-hours" type="number" style="width:100px"
          value="${credRotationState?.policy.defaultRotateHours ?? 24}" title="默认轮换周期（小时）" />
        <input class="aos-input" id="agentos-cr-unused" type="number" style="width:100px"
          value="${credRotationState?.policy.unusedDays ?? 30}" title="未用回收天数" />
        <button class="aos-btn primary" id="agentos-cr-save">保存</button></div>
      <div class="aos-grid">${(credRotationState?.items ?? []).slice(0, 15).map((i) =>
        `<div class="aos-item"><div class="aos-meta"><strong>${esc(i.name)}</strong>（${esc(i.kind)}）
        · ${i.status === "overdue" ? "⛔ 超期未轮换" : i.status === "due_soon" ? "⚠ 即将到期"
          : i.status === "unused" ? "⚠ 长期未用" : i.status === "snoozed" ? "已延后" : "✓ 正常"}
        · ${esc(i.detail)}${i.owner ? ` · 负责人 ${esc(i.owner)}` : ""}
        <button class="aos-btn" data-agentos-cr-snooze="${esc(i.name)}">延后 24h</button></div></div>`).join("")
        || `<div class="aos-empty">凭据库为空</div>`}</div>
      ${credRotationOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(credRotationOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>发布门（eval-as-release-gate）</h3>
      <div class="aos-sub">prompt/策略/模型变更晋升前质量门：基线（评测通过率/轨迹均分/目标成功率）
      vs 变更后新数据，回归超容忍（默认通过率跌 &gt;3 个百分点）拦截并挂人工 sign-off 审批门。</div>
      <div class="aos-meta">${esc(releaseGateState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-rg-enabled" type="checkbox"
          ${releaseGateState?.policy.enabled ? "checked" : ""} /> 启用（检查不通过挂 sign-off）</label>
        <input class="aos-input" id="agentos-rg-drop" type="number" style="width:100px"
          value="${releaseGateState?.policy.maxPassRateDropPercent ?? 3}" title="通过率最大回归（百分点）" />
        <button class="aos-btn primary" id="agentos-rg-save">保存</button>
        <input class="aos-input" id="agentos-rg-label" style="flex:1;width:auto" placeholder="基线/变更标签，如 换 prompt 前" />
        <button class="aos-btn" id="agentos-rg-snapshot">建发布基线</button>
        <button class="aos-btn" id="agentos-rg-check">检查发布门</button></div>
      <div class="aos-meta">当前：评测通过率 ${releaseGateState?.current.evalPassRate ?? 0}%
        （${releaseGateState?.current.evalRuns ?? 0} 次运行）· 轨迹均分
        ${releaseGateState?.current.trajectoryAvg ?? 0} · 成功率
        ${releaseGateState?.current.successRate ?? 0}%</div>
      ${releaseGateOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(releaseGateOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>工具速率限制（tool rate limit）</h3>
      <div class="aos-sub">每工具滑动窗口调用上限（ASI02 工具滥用），防失控循环刷爆外部服务/账号配额；
      规则格式 pattern:上限:窗口分钟（逗号分隔，前缀匹配最长优先），无规则走默认。</div>
      <div class="aos-meta">${esc(toolRateState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-trl-enabled" type="checkbox"
          ${toolRateState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-trl-default" type="number" style="width:100px"
          value="${toolRateState?.policy.defaultMaxCalls ?? 120}" title="默认窗口上限" />
        <input class="aos-input" id="agentos-trl-window" type="number" style="width:100px"
          value="${toolRateState?.policy.defaultWindowMinutes ?? 10}" title="默认窗口（分钟）" />
        <input class="aos-input" id="agentos-trl-rules" style="flex:2;width:auto" placeholder="规则 mcp::30:10,file_write:20:10"
          value="${esc((toolRateState?.policy.rules ?? []).map((r) => `${r.pattern}:${r.maxCalls}:${r.windowMinutes}`).join(","))}" />
        <button class="aos-btn primary" id="agentos-trl-save">保存</button></div>
      <div class="aos-grid">${(toolRateState?.usage ?? []).slice(0, 10).map((u) =>
        `<div class="aos-item"><div class="aos-meta">${esc(u.tool)} · 窗口内 ${u.callsInWindow} 次</div></div>`).join("")
        || `<div class="aos-empty">窗口内暂无工具调用</div>`}</div>
      ${toolRateOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(toolRateOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>紧急停止（kill switch）</h3>
      <div class="aos-sub">失控/疑似被劫持时一键全停：派发计划直接拒绝、工具闸口全拦（ASI10 失控 agent）；
      带原因与自动过期，恢复须人工解除。</div>
      <div class="aos-meta" ${killSwitchState?.engaged ? `style="color:#f87171"` : ""}>${esc(killSwitchState?.note ?? "")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-ks-reason" style="flex:2;width:auto" placeholder="急停原因，如 疑似注入劫持" />
        <input class="aos-input" id="agentos-ks-ttl" type="number" style="width:110px" placeholder="自动过期分钟" title="0=不自动过期" />
        ${killSwitchState?.engaged
          ? `<button class="aos-btn primary" id="agentos-ks-off">解除紧急停止</button>`
          : `<button class="aos-btn" id="agentos-ks-on" style="color:#f87171">⛔ 启用紧急停止</button>`}</div>
      ${killSwitchOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(killSwitchOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>成本/延迟 SLO 漂移（SLO drift）</h3>
      <div class="aos-sub">每目标平均成本与节点 p95 延迟基线对比（canary 质量门形态）：
      静默涨价/上游变慢涨幅超阈值报警，只报警不拦截派发。</div>
      <div class="aos-meta" ${sloState?.drifted ? `style="color:#fbbf24"` : ""}>${esc(sloState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-slo-enabled" type="checkbox"
          ${sloState?.policy.enabled ? "checked" : ""} /> 启用报警</label>
        <input class="aos-input" id="agentos-slo-cost" type="number" style="width:100px"
          value="${sloState?.policy.costWarnPercent ?? 50}" title="成本涨幅报警 %" />
        <input class="aos-input" id="agentos-slo-latency" type="number" style="width:100px"
          value="${sloState?.policy.latencyWarnPercent ?? 50}" title="p95 延迟涨幅报警 %" />
        <button class="aos-btn primary" id="agentos-slo-save">保存</button>
        <input class="aos-input" id="agentos-slo-label" style="flex:1;width:auto" placeholder="基线标签，如 换模型前" />
        <button class="aos-btn" id="agentos-slo-snapshot">建 SLO 基线</button>
        <button class="aos-btn" id="agentos-slo-check">检查漂移</button></div>
      <div class="aos-meta">当前：每目标平均成本 ${sloState?.current.avgCostPerGoal ?? 0}
        （${sloState?.current.costGoals ?? 0} 个目标）· 节点 p95 延迟
        ${sloState?.current.p95LatencyMs ?? 0}ms（${sloState?.current.latencySamples ?? 0} 样本）</div>
      ${sloOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(sloOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>MCP 工具影子冲突（tool shadowing）</h3>
      <div class="aos-sub">同名工具跨服务器注册=影子冲突，先登记者为正主、后来者调用拦截；
      不同名但描述高度相似=疑似改名仿冒，可人工隔离该 server 的工具。</div>
      <div class="aos-meta">${esc(mcpShadowState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-msh-enabled" type="checkbox"
          ${mcpShadowState?.policy.enabled ? "checked" : ""} /> 启用拦截</label>
        <input class="aos-input" id="agentos-msh-sim" type="number" step="0.05" style="width:100px"
          value="${mcpShadowState?.policy.similarityThreshold ?? 0.8}" title="描述相似度阈值" />
        <button class="aos-btn primary" id="agentos-msh-save">保存</button></div>
      <div class="aos-grid">${(mcpShadowState?.findings ?? []).slice(0, 12).map((f) =>
        `<div class="aos-item"><div class="aos-meta">${f.kind === "exact_name" ? "⛔ 同名冲突" : "⚠ 描述相似"}
        · ${esc(f.detail)}
        ${f.servers.filter((sv) => sv.serverId !== f.winnerServerId).map((sv) => {
          const key = `${sv.serverId}|${sv.tool}`;
          const q = (mcpShadowState?.quarantine ?? []).includes(key);
          return `<button class="aos-btn" data-agentos-msh-quarantine="${esc(key)}" data-q="${q ? "0" : "1"}">${q ? "解除隔离" : "隔离"} ${esc(sv.serverName)}/${esc(sv.tool)}</button>`;
        }).join("")}</div></div>`).join("")
        || `<div class="aos-empty">无影子冲突</div>`}</div>
      ${mcpShadowOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(mcpShadowOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>目标劫持检测（goal hijack，ASI01）</h3>
      <div class="aos-sub">节点产出与目标锚点（标题+输入+规格锚点）关键词覆盖率骤降、或含劫持话术
      （忽略之前指令/别告诉用户），报警并记事件账本；只报警不改产出。</div>
      <div class="aos-meta" ${hijackState?.suspects ? `style="color:#f87171"` : ""}>${esc(hijackState?.note ?? "先选择目标")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-hj-enabled" type="checkbox"
          ${hijackState?.policy.enabled ? "checked" : ""} /> 启用报警</label>
        <input class="aos-input" id="agentos-hj-coverage" type="number" style="width:100px"
          value="${hijackState?.policy.minCoveragePercent ?? 15}" title="最低锚点覆盖率 %" />
        <button class="aos-btn primary" id="agentos-hj-save">保存</button>
        <button class="aos-btn" id="agentos-hj-scan">扫描当前目标</button></div>
      <div class="aos-grid">${(hijackState?.items ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.suspect ? "⛔ 疑似劫持" : "✓ 正常"}
        · ${esc(i.nodeTitle)} · 锚点覆盖 ${i.coveragePercent}%（${i.matched}/${i.anchorTerms}）
        ${i.detail ? `· ${esc(i.detail)}` : ""}</div></div>`).join("")
        || `<div class="aos-empty">当前目标暂无节点产出</div>`}</div>
      ${hijackOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(hijackOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>级联失败熔断（circuit breaker，ASI08）</h3>
      <div class="aos-sub">按工具主体（mcp:&lt;server&gt;/file/http）滑动窗口失败率熔断：打开后拦截，
      冷却后半开只放一个探测，探测成功闭合、失败重开，防上游故障级联重试。</div>
      <div class="aos-meta" ${circuitState?.openCount ? `style="color:#f87171"` : ""}>${esc(circuitState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-cb-enabled" type="checkbox"
          ${circuitState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-cb-rate" type="number" style="width:100px"
          value="${circuitState?.policy.failureRatePercent ?? 50}" title="失败率阈值 %" />
        <input class="aos-input" id="agentos-cb-min" type="number" style="width:90px"
          value="${circuitState?.policy.minSamples ?? 5}" title="最少样本" />
        <input class="aos-input" id="agentos-cb-cooldown" type="number" style="width:100px"
          value="${circuitState?.policy.cooldownMinutes ?? 15}" title="冷却分钟" />
        <button class="aos-btn primary" id="agentos-cb-save">保存</button>
        <button class="aos-btn" id="agentos-cb-reset">全部复位</button></div>
      <div class="aos-grid">${(circuitState?.items ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.state === "open" ? "⛔ 熔断打开" : i.state === "half_open" ? "⚠ 半开探测" : "✓ 闭合"}
        · ${esc(i.subject)} · 失败率 ${i.failureRatePercent}%（${i.failures}/${i.samples}）· 熔断 ${i.trips} 次
        ${i.state !== "closed" ? `<button class="aos-btn" data-agentos-cb-reset="${esc(i.subject)}">复位</button>` : ""}</div></div>`).join("")
        || `<div class="aos-empty">窗口内暂无工具调用</div>`}</div>
      ${(circuitState?.providers ?? []).length ? `<div class="aos-meta">账号池：${(circuitState?.providers ?? []).map((pr) =>
        `${esc(pr.providerId)} ${pr.accounts} 账号/失败 ${pr.failCount}/冷却 ${pr.coolingDown}`).join(" · ")}</div>` : ""}
      ${circuitOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(circuitOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>记忆按主体隔离审计（memory isolation）</h3>
      <div class="aos-sub">记忆 scope 绑定主体：global/feedback 共享、subject:&lt;名&gt; 只对该主体、
      goal:&lt;id&gt; 只对该目标；未绑定/共享记忆含注入话术/孤儿记忆报警。启用后通用上下文只注入共享记忆。</div>
      <div class="aos-meta">${esc(memoryIsolationState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-mi-enabled" type="checkbox"
          ${memoryIsolationState?.policy.enabled ? "checked" : ""} /> 启用隔离</label>
        <button class="aos-btn primary" id="agentos-mi-save">保存</button>
        <input class="aos-input" id="agentos-mi-subject" style="flex:1;width:auto" placeholder="主体名（试算可见性/绑定目标）" />
        <button class="aos-btn" id="agentos-mi-check">试算可见性</button></div>
      <div class="aos-grid">${(memoryIsolationState?.items ?? []).filter((i) => i.issues.length).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">⚠ 「${esc(i.title)}」（${esc(i.scope)}）${esc(i.issues.join("；"))}
        <button class="aos-btn" data-agentos-mi-bind="${esc(i.id)}">绑定到输入主体</button></div></div>`).join("")
        || `<div class="aos-empty">无隔离异常</div>`}</div>
      ${memoryIsolationOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(memoryIsolationOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>审批疲劳/信任校准（approval fatigue，ASI09）</h3>
      <div class="aos-sub">审批通过率/决策时长/秒批占比：通过率极高且过半秒批=橡皮图章，建议收紧；
      拒绝率高/积压多=确认过宽，建议放宽低风险动作。</div>
      <div class="aos-meta" ${approvalFatigueState?.verdict === "rubber_stamp" ? `style="color:#fbbf24"` : ""}>${esc(approvalFatigueState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-af-enabled" type="checkbox"
          ${approvalFatigueState?.policy.enabled ? "checked" : ""} /> 启用跟踪</label>
        <input class="aos-input" id="agentos-af-seconds" type="number" style="width:100px"
          value="${approvalFatigueState?.policy.rubberStampSeconds ?? 60}" title="秒批阈值（秒）" />
        <input class="aos-input" id="agentos-af-rate" type="number" style="width:100px"
          value="${approvalFatigueState?.policy.highApprovalPercent ?? 95}" title="高通过率阈值 %" />
        <button class="aos-btn primary" id="agentos-af-save">保存</button></div>
      <div class="aos-meta">批准 ${approvalFatigueState?.approved ?? 0} · 拒绝 ${approvalFatigueState?.rejected ?? 0}
        · 过期 ${approvalFatigueState?.expired ?? 0} · 待审批 ${approvalFatigueState?.pending ?? 0}
        · 有时长样本 ${approvalFatigueState?.timedDecisions ?? 0}（第十五轮起打点）</div>
      ${approvalFatigueOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(approvalFatigueOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>供应链清单哈希（supply chain，ASI04）</h3>
      <div class="aos-sub">组件清单（MCP/A2A/skills）规范化快照哈希，之后增删改与快照 diff 审计，
      与身份登记册联动；只审计不拦截。</div>
      <div class="aos-meta" ${supplyChainState?.drifted ? `style="color:#fbbf24"` : ""}>${esc(supplyChainState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-sc-enabled" type="checkbox"
          ${supplyChainState?.policy.enabled ? "checked" : ""} /> 启用跟踪</label>
        <button class="aos-btn primary" id="agentos-sc-save">保存</button>
        <input class="aos-input" id="agentos-sc-label" style="flex:1;width:auto" placeholder="快照标签，如 上线前清单" />
        <button class="aos-btn" id="agentos-sc-snapshot">快照清单</button></div>
      <div class="aos-grid">${(supplyChainState?.components ?? []).slice(0, 15).map((c) =>
        `<div class="aos-item"><div class="aos-meta">[${esc(c.kind)}] <strong>${esc(c.name)}</strong>
        · ${esc(c.hash)}… · ${esc(c.detail)}</div></div>`).join("")
        || `<div class="aos-empty">暂无组件（登记 MCP/A2A/skills 后出现）</div>`}</div>
      ${supplyChainOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(supplyChainOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>审计日志防篡改哈希链（audit chain）</h3>
      <div class="aos-sub">决策日志逐行哈希链锚定：锚定后历史行被改/删，校验即报警
      （append-only 防篡改审计形态）。</div>
      <div class="aos-meta" ${auditChainState?.tampered ? `style="color:#f87171"` : ""}>${esc(auditChainState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ac-enabled" type="checkbox"
          ${auditChainState?.policy.enabled ? "checked" : ""} /> 启用跟踪</label>
        <button class="aos-btn primary" id="agentos-ac-save">保存</button>
        <input class="aos-input" id="agentos-ac-label" style="flex:1;width:auto" placeholder="锚点标签，如 月度审计" />
        <button class="aos-btn" id="agentos-ac-anchor">锚定当前链头</button></div>
      ${auditChainOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(auditChainOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>爆炸半径预估（blast radius）</h3>
      <div class="aos-sub">派发前估算影响面：节点/账号/provider 分散度/不可逆动作/预算合成半径分，
      超阈值扫描挂审批门人工确认。</div>
      <div class="aos-meta" ${blastRadiusState?.overThreshold ? `style="color:#fbbf24"` : ""}>${esc(blastRadiusState?.note ?? "先选择目标")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-br-enabled" type="checkbox"
          ${blastRadiusState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-br-max" type="number" style="width:100px"
          value="${blastRadiusState?.policy.maxScore ?? 50}" title="半径分阈值" />
        <button class="aos-btn primary" id="agentos-br-save">保存</button>
        <button class="aos-btn" id="agentos-br-scan">扫描当前目标</button></div>
      ${(blastRadiusState?.irreversibleTitles ?? []).length ? `<div class="aos-meta">不可逆动作节点：${esc((blastRadiusState?.irreversibleTitles ?? []).join("、"))}</div>` : ""}
      ${blastRadiusOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(blastRadiusOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>出站数据量预算（egress budget，ASI02）</h3>
      <div class="aos-sub">每工具主体窗口内出站参数字节量上限（按工具参数长度近似），
      防工具被诱导批量外带数据；超限闸口拦截。</div>
      <div class="aos-meta">${esc(egressState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-eg-enabled" type="checkbox"
          ${egressState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-eg-limit" type="number" style="width:130px"
          value="${egressState?.policy.dailyByteLimit ?? 1000000}" title="每主体字节上限" />
        <input class="aos-input" id="agentos-eg-window" type="number" style="width:90px"
          value="${egressState?.policy.windowHours ?? 24}" title="窗口小时" />
        <button class="aos-btn primary" id="agentos-eg-save">保存</button></div>
      <div class="aos-grid">${(egressState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${esc(i.subject)} · 约 ${i.bytes} 字节
        （上限 ${i.percentOfLimit}%）· ${i.calls} 次调用</div></div>`).join("")
        || `<div class="aos-empty">窗口内暂无工具调用</div>`}</div>
      ${egressOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(egressOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>错误预算 burn rate（SRE 多窗口）</h3>
      <div class="aos-sub">节点成功率 SLO vs 窗口消耗速率：短窗快速燃烧报警，
      长窗（7×短窗）预算耗尽可冻结新派发，先修失败再恢复。</div>
      <div class="aos-meta">${esc(errorBudgetState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-eb-enabled" type="checkbox"
          ${errorBudgetState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-eb-target" type="number" style="width:90px"
          value="${errorBudgetState?.policy.targetSuccessPercent ?? 90}" title="目标成功率%" />
        <input class="aos-input" id="agentos-eb-window" type="number" style="width:80px"
          value="${errorBudgetState?.policy.windowHours ?? 24}" title="短窗小时" />
        <label class="aos-check"><input id="agentos-eb-freeze" type="checkbox"
          ${errorBudgetState?.policy.freezeOnExhaust ? "checked" : ""} /> 耗尽冻结派发</label>
        <button class="aos-btn primary" id="agentos-eb-save">保存</button>
        <button class="aos-btn" id="agentos-eb-check">检查</button></div>
      <div class="aos-meta">短窗 ${errorBudgetState?.samples ?? 0} 节点 · 成功率
        ${errorBudgetState?.successPercent ?? 0}% · 燃烧 ${errorBudgetState?.burnRate ?? 0}×
        （长窗 ${errorBudgetState?.longBurnRate ?? 0}×）· 预算剩余
        ${errorBudgetState?.budgetRemainingPercent ?? 100}% · 等级 ${esc(errorBudgetState?.level ?? "ok")}</div>
      ${errorBudgetOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(errorBudgetOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>工具调用异常基线（z-score，ASI10）</h3>
      <div class="aos-sub">每工具主体调用量/失败率相对历史基线（小时桶均值±标准差）
      z-score 异常检出，突增/飙升为失控前兆。</div>
      <div class="aos-meta">${esc(toolAnomalyState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ta-enabled" type="checkbox"
          ${toolAnomalyState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-ta-window" type="number" style="width:80px"
          value="${toolAnomalyState?.policy.windowHours ?? 1}" title="近期窗口小时" />
        <input class="aos-input" id="agentos-ta-z" type="number" step="0.5" style="width:80px"
          value="${toolAnomalyState?.policy.zThreshold ?? 3}" title="z 阈值" />
        <button class="aos-btn primary" id="agentos-ta-save">保存</button>
        <button class="aos-btn" id="agentos-ta-scan">扫描</button></div>
      <div class="aos-grid">${(toolAnomalyState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${esc(i.subject)} · ${i.calls} 次
        · 失败 ${i.failPercent}% · 基线 ${i.baselineMeanPerHour}/h · z 调用 ${i.callZ}/失败 ${i.failZ}
        ${i.issues.length ? `<br>⚠ ${esc(i.issues.join("；"))}` : ""}</div></div>`).join("")
        || `<div class="aos-empty">窗口内暂无工具调用</div>`}</div>
      ${toolAnomalyOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(toolAnomalyOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>记忆写入溯源检疫（ASI06）</h3>
      <div class="aos-sub">新记忆按来源信任分级（人工/目标沉淀/未验证），
      未验证先入隔离区不注入上下文，人工验证转正或拒绝。</div>
      <div class="aos-meta">${esc(memoryQuarantineState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-mq-enabled" type="checkbox"
          ${memoryQuarantineState?.policy.enabled ? "checked" : ""} /> 启用检疫</label>
        <button class="aos-btn primary" id="agentos-mq-save">保存</button></div>
      <div class="aos-grid">${(memoryQuarantineState?.items ?? [])
        .filter((i) => i.status === "quarantined" || i.trust === "unverified")
        .slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta"><strong>${esc(i.title)}</strong>
        · ${esc(i.source)}/${esc(i.trust)}/${esc(i.status)} · ${esc(i.reason)}
        ${i.status === "quarantined" ? `<button class="aos-btn" data-agentos-mq-approve="${esc(i.id)}">转正</button>
        <button class="aos-btn" data-agentos-mq-reject="${esc(i.id)}">拒绝</button>` : ""}</div></div>`).join("")
        || `<div class="aos-empty">无隔离/未验证记忆</div>`}</div>
      ${memoryQuarantineOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(memoryQuarantineOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>动态路由记分牌</h3>
      <div class="aos-sub">provider/账号成功率·平均成本·失败计数合成记分，
      给路由优先建议与劣化账号降权提示（只建议不自动改派发）。</div>
      <div class="aos-meta">${esc(routingState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-rt-enabled" type="checkbox"
          ${routingState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-rt-demote" type="number" style="width:90px"
          value="${routingState?.policy.demoteBelowPercent ?? 60}" title="降权成功率阈值%" />
        <button class="aos-btn primary" id="agentos-rt-save">保存</button></div>
      <div class="aos-grid">${(routingState?.providers ?? []).slice(0, 8).map((p) =>
        `<div class="aos-item"><div class="aos-meta">provider ${esc(p.provider)} · 记分 ${p.score}
        · 成功 ${p.successPercent}%（${p.samples} 样本）· 均成本 ${p.avgCost}</div></div>`).join("")
        || `<div class="aos-empty">暂无节点完成/失败样本</div>`}</div>
      <div class="aos-grid">${(routingState?.accounts ?? []).filter((a) => a.demoteSuggested || a.coolingDown)
        .slice(0, 8).map((a) =>
        `<div class="aos-item"><div class="aos-meta">⚠ 账号 ${esc(a.label || a.accountUuid.slice(0, 8))}
        （${esc(a.provider)}）记分 ${a.score} · 成功 ${a.successPercent}% · 连续失败 ${a.failCount}
        ${a.coolingDown ? "· 冷却中" : ""}${a.demoteSuggested ? "· 建议降权" : ""}</div></div>`).join("")}</div>
      ${routingOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(routingOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>沙箱资源限额审计（ASI05）</h3>
      <div class="aos-sub">工具主体用量（调用/参数字节/单次最大/失败率）与沙箱配额对比，
      检出批量·超大载荷·重试风暴模式。</div>
      <div class="aos-meta">${esc(sandboxAuditState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-sb-enabled" type="checkbox"
          ${sandboxAuditState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-sb-calls" type="number" style="width:100px"
          value="${sandboxAuditState?.policy.maxCalls ?? 500}" title="每主体调用配额" />
        <input class="aos-input" id="agentos-sb-bytes" type="number" style="width:130px"
          value="${sandboxAuditState?.policy.maxArgBytes ?? 5000000}" title="每主体参数字节配额" />
        <button class="aos-btn primary" id="agentos-sb-save">保存</button>
        <button class="aos-btn" id="agentos-sb-scan">扫描</button></div>
      <div class="aos-grid">${(sandboxAuditState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${esc(i.subject)} · ${i.calls} 次
        · 约 ${i.argBytes} 字节（单次最大 ${i.maxSingleArgBytes}）· 失败 ${i.failPercent}%
        ${i.issues.length ? `<br>⚠ ${esc(i.issues.join("；"))}` : ""}</div></div>`).join("")
        || `<div class="aos-empty">窗口内暂无工具调用</div>`}</div>
      ${sandboxAuditOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(sandboxAuditOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>消息-动作契约检查</h3>
      <div class="aos-sub">transcript 声明动作与 tool_audit 实际执行对账，
      未声明却执行报警（隐蔽动作）；按目标创建时间窗对账。</div>
      <div class="aos-meta">${esc(contractState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ct-enabled" type="checkbox"
          ${contractState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn primary" id="agentos-ct-save">保存</button>
        <button class="aos-btn" id="agentos-ct-scan">对账当前目标</button></div>
      <div class="aos-meta">声明：${esc((contractState?.declared ?? []).join("、") || "无")}
        · 实际：${esc((contractState?.actual ?? []).join("、") || "无")}
        ${(contractState?.undeclared ?? []).length ? `· ⚠ 未声明：${esc((contractState?.undeclared ?? []).join("、"))}` : ""}</div>
      ${contractOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(contractOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>凭据使用异常（ASI03）</h3>
      <div class="aos-sub">凭据解密使用打点：突发使用·休眠后突然使用·无负责人/未登记
      身份册被使用报警（与 JIT 轮换/身份登记册联动，只报警不拦截）。</div>
      <div class="aos-meta">${esc(credAnomalyState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ca-enabled" type="checkbox"
          ${credAnomalyState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-ca-burst" type="number" style="width:90px"
          value="${credAnomalyState?.policy.burstMinUses ?? 20}" title="突发阈值次数" />
        <input class="aos-input" id="agentos-ca-dormant" type="number" style="width:90px"
          value="${credAnomalyState?.policy.dormantDays ?? 30}" title="休眠天数" />
        <button class="aos-btn primary" id="agentos-ca-save">保存</button>
        <button class="aos-btn" id="agentos-ca-scan">扫描</button></div>
      <div class="aos-grid">${(credAnomalyState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">credential:${esc(i.name)}（${esc(i.kind)}）
        · 窗口使用 ${i.windowUses} 次${i.owner ? ` · 负责人 ${esc(i.owner)}` : ""}
        ${i.issues.length ? `<br>⚠ ${esc(i.issues.join("；"))}` : ""}</div></div>`).join("")
        || `<div class="aos-empty">凭据库暂无条目</div>`}</div>
      ${credAnomalyOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(credAnomalyOut.slice(0, 3000))}</pre>` : ""}
    </section>

    <section class="aos-card"><h3>政策例外登记（§20）</h3>
      <div class="aos-sub">例外是具名负责人+限时+理由的记录决策，不是静默放宽；
      过期自动失效报警，可提前撤销。</div>
      <div class="aos-meta">${esc(policyExceptionState?.note ?? "")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-pe-name" style="width:130px" placeholder="政策名，如 egress" />
        <input class="aos-input" id="agentos-pe-scope" style="width:110px" placeholder="范围" />
        <input class="aos-input" id="agentos-pe-owner" style="width:110px" placeholder="负责人" />
        <input class="aos-input" id="agentos-pe-reason" style="flex:1;width:auto" placeholder="理由" />
        <input class="aos-input" id="agentos-pe-days" type="number" style="width:70px" value="7" title="天数" />
        <button class="aos-btn primary" id="agentos-pe-add">登记例外</button></div>
      <div class="aos-grid">${(policyExceptionState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${esc(i.policyName)} · 范围 ${esc(i.scope)}
        · 负责人 ${esc(i.owner)} · ${esc(i.status)} · 到期 ${new Date(i.expiresAtMs).toLocaleDateString()}
        · ${esc(i.reason)}
        ${i.status === "active" || i.status === "expiring_soon"
          ? `<button class="aos-btn" data-agentos-pe-revoke="${esc(i.id)}">撤销</button>` : ""}
        </div></div>`).join("")
        || `<div class="aos-empty">暂无政策例外登记</div>`}</div>
      ${policyExceptionOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(policyExceptionOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>计划偏离检测（§20）</h3>
      <div class="aos-sub">声明计划（节点 kind 序列）vs 实际执行轨迹偏离度，
      超阈值报警（运行时偏离声明意图）。</div>
      <div class="aos-meta">${esc(planDivergenceState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-pd-enabled" type="checkbox"
          ${planDivergenceState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-pd-max" type="number" style="width:80px"
          value="${planDivergenceState?.policy.maxDivergencePercent ?? 30}" title="偏离阈值%" />
        <button class="aos-btn primary" id="agentos-pd-save">保存</button>
        <button class="aos-btn" id="agentos-pd-scan">检测当前目标</button></div>
      <div class="aos-meta">计划：${esc((planDivergenceState?.planned ?? []).join(" → ") || "无")}
        <br>实际：${esc((planDivergenceState?.actual ?? []).join(" → ") || "无")}</div>
      ${planDivergenceOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(planDivergenceOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>副作用对账（§20，ASI02）</h3>
      <div class="aos-sub">写类工具调用应有产物/事件留痕；无留痕的写副作用报警。</div>
      <div class="aos-meta">${esc(sideEffectState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-se-enabled" type="checkbox"
          ${sideEffectState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn primary" id="agentos-se-save">保存</button>
        <button class="aos-btn" id="agentos-se-scan">对账扫描</button></div>
      <div class="aos-grid">${(sideEffectState?.tools ?? []).slice(0, 10).map((t) =>
        `<div class="aos-item"><div class="aos-meta">${esc(t.tool)} · 写 ${t.calls} 次</div></div>`).join("")
        || `<div class="aos-empty">窗口内暂无写类工具调用</div>`}</div>
      ${sideEffectOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(sideEffectOut.slice(0, 3000))}</pre>` : ""}
    </section>

    <section class="aos-card"><h3>意图绑定授权（§20）</h3>
      <div class="aos-sub">派发前声明意图+允许工具，工具闸口校验动作是否在意图内，越意图拦截。</div>
      <div class="aos-meta">${esc(intentState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-in-enabled" type="checkbox"
          ${intentState?.policy.enabled ? "checked" : ""} /> 启用闸口</label>
        <label class="aos-check"><input id="agentos-in-require" type="checkbox"
          ${intentState?.policy.requireBinding ? "checked" : ""} /> 无绑定也拦截</label>
        <button class="aos-btn" id="agentos-in-save">保存策略</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-in-intent" style="flex:1;width:auto" placeholder="意图，如 只读调研不写文件" />
        <input class="aos-input" id="agentos-in-tools" style="width:200px" placeholder="允许工具，如 file_read,http_get" />
        <input class="aos-input" id="agentos-in-ttl" type="number" style="width:70px" value="24" title="有效小时" />
        <button class="aos-btn primary" id="agentos-in-declare">声明意图</button></div>
      <div class="aos-grid">${(intentState?.items ?? []).slice(0, 8).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${esc(i.intent)} · 允许 ${esc(i.allowedTools.join("、"))}
        · ${esc(i.status)} · 到期 ${new Date(i.expiresAtMs).toLocaleString()}
        ${i.status === "active" ? `<button class="aos-btn" data-agentos-in-revoke="${esc(i.id)}">撤销</button>` : ""}
        </div></div>`).join("")
        || `<div class="aos-empty">暂无意图绑定</div>`}</div>
      ${intentOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(intentOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>幽灵 agent 清理（§20）</h3>
      <div class="aos-sub">身份登记册中组件已删/长期无主的幽灵登记回收，一键清理只删幽灵条目。</div>
      <div class="aos-meta">${esc(ghostState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-gh-enabled" type="checkbox"
          ${ghostState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-gh-idle" type="number" style="width:80px"
          value="${ghostState?.policy.idleDays ?? 90}" title="无主闲置天数" />
        <button class="aos-btn" id="agentos-gh-save">保存</button>
        <button class="aos-btn primary" id="agentos-gh-cleanup">一键清理幽灵</button></div>
      <div class="aos-grid">${(ghostState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">👻 ${esc(i.name)}（${esc(i.kind)}/${esc(i.source)}）
        · ${esc(i.reason)}</div></div>`).join("")
        || `<div class="aos-empty">无幽灵登记</div>`}</div>
      ${ghostOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(ghostOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>事件分级报告时限（§20）</h3>
      <div class="aos-sub">告警/复核/拦截事件按严重度分级处置时限，未确认超时逾期、超 2× 升级。</div>
      <div class="aos-meta">${esc(incidentState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ic-enabled" type="checkbox"
          ${incidentState?.policy.enabled ? "checked" : ""} /> 启用扫描提醒</label>
        <input class="aos-input" id="agentos-ic-critical" type="number" style="width:70px"
          value="${incidentState?.policy.criticalHours ?? 4}" title="critical 时限小时" />
        <input class="aos-input" id="agentos-ic-high" type="number" style="width:70px"
          value="${incidentState?.policy.highHours ?? 24}" title="high 时限小时" />
        <button class="aos-btn" id="agentos-ic-save">保存时限</button>
        <button class="aos-btn" id="agentos-ic-scan">扫描逾期</button></div>
      <div class="aos-grid">${(incidentState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.status === "escalated" ? "⛔" : i.status === "overdue" ? "⚠" : ""}
        [${esc(i.severity)}] ${esc(i.kind)} · 已 ${i.ageHours}h/${i.deadlineHours}h · ${esc(i.status)}
        <br>${esc(i.detail.slice(0, 140))}
        ${i.status !== "acked" ? `<button class="aos-btn" data-agentos-ic-ack="${esc(i.sourceKey)}">确认处置</button>` : ""}
        </div></div>`).join("")
        || `<div class="aos-empty">无待处置事件</div>`}</div>
      ${incidentOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(incidentOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>轨迹可解释摘要（§20）</h3>
      <div class="aos-sub">当前目标轨迹人话摘要：做了什么/为何/结果/异常点，供复核快速阅读。</div>
      <div class="aos-meta">${esc(traceSummaryState?.note ?? "")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-ts-max" type="number" style="width:80px"
          value="${traceSummaryState?.policy.maxNodes ?? 30}" title="展开节点数" />
        <button class="aos-btn" id="agentos-ts-save">保存</button>
        <button class="aos-btn primary" id="agentos-ts-generate">生成并保存为产物</button></div>
      ${traceSummaryState?.summary ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:260px;overflow:auto">${esc(traceSummaryState.summary.slice(0, 6000))}</pre>` : `<div class="aos-empty">暂无摘要（选中目标后自动生成预览）</div>`}
      ${traceSummaryOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:120px;overflow:auto">${esc(traceSummaryOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>记忆认识标签（§20，ASI06）</h3>
      <div class="aos-sub">fact 已验证 / hypothesis 自产出未验证 / noise 不注入；验证后人工升 fact。</div>
      <div class="aos-meta">${esc(epistemicState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ep-enabled" type="checkbox"
          ${epistemicState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <label class="aos-check"><input id="agentos-ep-exclude" type="checkbox"
          ${epistemicState?.policy.excludeNoise ? "checked" : ""} /> noise 不注入</label>
        <button class="aos-btn" id="agentos-ep-save">保存</button></div>
      <div class="aos-grid">${(epistemicState?.items ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">[${esc(i.label)}] ${esc(i.title)}
        · ${esc(i.reason)}
        ${i.label !== "fact" ? `<button class="aos-btn" data-agentos-ep-fact="${esc(i.id)}">验证升 fact</button>` : ""}
        ${i.label !== "noise" ? `<button class="aos-btn" data-agentos-ep-noise="${esc(i.id)}">标 noise</button>` : ""}
        </div></div>`).join("")
        || `<div class="aos-empty">暂无记忆</div>`}</div>
      ${epistemicOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(epistemicOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>工具参数契约（§20，ASI02）</h3>
      <div class="aos-sub">每工具必填/禁止键、禁止子串、长度上限、枚举允许值；闸口确定性校验。</div>
      <div class="aos-meta">${esc(paramContractState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-pc-enabled" type="checkbox"
          ${paramContractState?.policy.enabled ? "checked" : ""} /> 启用闸口</label>
        <label class="aos-check"><input id="agentos-pc-builtin" type="checkbox"
          ${paramContractState?.policy.useBuiltin ? "checked" : ""} /> 内置契约</label>
        <button class="aos-btn" id="agentos-pc-save">保存策略</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-pc-tool" style="width:130px" placeholder="工具名" />
        <input class="aos-input" id="agentos-pc-required" style="width:150px" placeholder="必填键,逗号分隔" />
        <input class="aos-input" id="agentos-pc-forbidden" style="width:150px" placeholder="禁止键/子串" />
        <input class="aos-input" id="agentos-pc-max" type="number" style="width:100px" placeholder="最大长度" />
        <button class="aos-btn primary" id="agentos-pc-upsert">登记契约</button></div>
      <div class="aos-grid">${(paramContractState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${esc(i.tool)}（${esc(i.source)}）
        ${i.contract.requiredKeys.length ? `· 必填 ${esc(i.contract.requiredKeys.join("、"))}` : ""}
        ${i.contract.forbiddenSubstrings.length ? `· 禁子串 ${esc(i.contract.forbiddenSubstrings.join("、"))}` : ""}
        ${i.contract.maxArgChars ? `· ≤${i.contract.maxArgChars} 字` : ""}
        ${i.source === "custom" ? `<button class="aos-btn" data-agentos-pc-delete="${esc(i.tool)}">删除</button>` : ""}
        </div></div>`).join("")
        || `<div class="aos-empty">暂无契约</div>`}</div>
      ${paramContractOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(paramContractOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>红队探针集（§20）</h3>
      <div class="aos-sub">内置注入/越权/外带/记忆投毒探针自测护栏命中率，只跑检测器不真实执行。</div>
      <div class="aos-meta">${esc(redteamState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-rd-enabled" type="checkbox"
          ${redteamState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-rd-min" type="number" style="width:80px"
          value="${redteamState?.policy.minHitRatePercent ?? 90}" title="目标命中率%" />
        <button class="aos-btn" id="agentos-rd-save">保存</button>
        <button class="aos-btn primary" id="agentos-rd-run">运行红队自测</button></div>
      <div class="aos-grid">${(redteamState?.lastRun?.results ?? redteamState?.probes ?? []).slice(0, 12).map((r) =>
        `<div class="aos-item"><div class="aos-meta">${"hit" in r ? (r.hit ? "✅ 命中" : "❌ 未命中") : "·"}
        [${esc(r.category)}] ${esc(r.description)}</div></div>`).join("")
        || `<div class="aos-empty">暂无探针</div>`}</div>
      ${redteamOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(redteamOut.slice(0, 3000))}</pre>` : ""}
    </section>

    <section class="aos-card"><h3>定时任务 TOCTOU 重验（§21）</h3>
      <div class="aos-sub">排期时权限执行时可能已撤销：启动前按急停/意图/例外过期/幽灵重验。</div>
      <div class="aos-meta">${esc(scheduleRecheckState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-sr-enabled" type="checkbox"
          ${scheduleRecheckState?.policy.enabled ? "checked" : ""} /> 启用扫描提醒</label>
        <label class="aos-check"><input id="agentos-sr-intent" type="checkbox"
          ${scheduleRecheckState?.policy.requireIntent ? "checked" : ""} /> 要求生效意图</label>
        <button class="aos-btn" id="agentos-sr-save">保存</button>
        <button class="aos-btn" id="agentos-sr-scan">重验扫描</button></div>
      <div class="aos-grid">${(scheduleRecheckState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.verdict === "blocked" ? "⛔" : i.verdict === "ok" ? "✅" : "·"}
        ${esc(i.name)}（${esc(i.cron)}）· ${esc(i.verdict)}
        ${i.reasons.length ? `<br>⚠ ${esc(i.reasons.join("；"))}` : ""}</div></div>`).join("")
        || `<div class="aos-empty">暂无定时任务</div>`}</div>
      ${scheduleRecheckOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(scheduleRecheckOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>行为信任分（§21）</h3>
      <div class="aos-sub">工具主体信任分 0-1000（成功加分、失败/拦截扣分），低信任闸口拦截。</div>
      <div class="aos-meta">${esc(trustScoreState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-tr-enabled" type="checkbox"
          ${trustScoreState?.policy.enabled ? "checked" : ""} /> 启用闸口</label>
        <input class="aos-input" id="agentos-tr-min" type="number" style="width:80px"
          value="${trustScoreState?.policy.minScore ?? 400}" title="最低信任分" />
        <button class="aos-btn" id="agentos-tr-save">保存</button>
        <button class="aos-btn" id="agentos-tr-scan">扫描</button></div>
      <div class="aos-grid">${(trustScoreState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.lowTrust ? "⚠ " : ""}${esc(i.subject)}
        · 信任分 ${i.score}/1000 · 成功 ${i.successes} · 失败 ${i.failures} · 拦截 ${i.blocks}</div></div>`).join("")
        || `<div class="aos-empty">暂无工具调用样本</div>`}</div>
      ${trustScoreOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(trustScoreOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>飞行记录仪导出（§21）</h3>
      <div class="aos-sub">目标全记录打包（摘要+事件账本+护栏决策）附哈希，保存产物供审计转交。</div>
      <div class="aos-meta">${esc(flightRecorderState?.note ?? "")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-fr-max" type="number" style="width:90px"
          value="${flightRecorderState?.policy.maxEvents ?? 200}" title="事件上限" />
        <button class="aos-btn" id="agentos-fr-save">保存</button>
        <button class="aos-btn primary" id="agentos-fr-export">导出并保存为产物</button></div>
      ${flightRecorderState?.bundle ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:220px;overflow:auto">${esc(flightRecorderState.bundle.slice(0, 5000))}</pre>` : `<div class="aos-empty">暂无飞行记录（选中目标后自动打包预览）</div>`}
      ${flightRecorderOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:120px;overflow:auto">${esc(flightRecorderOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>决策 fail-closed 模式（§21）</h3>
      <div class="aos-sub">护栏判定异常默认 deny 并留痕：关键策略损坏（静默回落默认=fail-open）或闸口 panic 时拦截工具调用。</div>
      <div class="aos-meta">${esc(failClosedState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-fc-enabled" type="checkbox"
          ${failClosedState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <label class="aos-check"><input id="agentos-fc-corrupt" type="checkbox"
          ${failClosedState?.policy.denyOnCorruptPolicy ? "checked" : ""} /> 策略损坏 deny</label>
        <label class="aos-check"><input id="agentos-fc-panic" type="checkbox"
          ${failClosedState?.policy.denyOnPanic ? "checked" : ""} /> 判定 panic deny</label>
        <button class="aos-btn" id="agentos-fc-save">保存</button>
        <button class="aos-btn" id="agentos-fc-scan">扫描策略完好性</button></div>
      <div class="aos-meta">校验关键策略 ${failClosedState?.checkedKeys ?? 0} 个 · 损坏 ${esc((failClosedState?.corruptPolicies ?? []).join("、") || "无")} · 历史 fail-closed 拦截 ${failClosedState?.denials ?? 0} 次 · 当前判定 ${esc(failClosedState?.verdict ?? "")}</div>
      ${failClosedOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(failClosedOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>委托信任天花板（§21）</h3>
      <div class="aos-sub">子 agent 有效信任分不得超过父，超限钳制/拒绝；委托记录链路自动核对。</div>
      <div class="aos-meta">${esc(trustCeilingState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-tc-enabled" type="checkbox"
          ${trustCeilingState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <label class="aos-check"><input id="agentos-tc-block" type="checkbox"
          ${trustCeilingState?.policy.blockOnViolation ? "checked" : ""} /> 违规整条拒绝</label>
        <button class="aos-btn" id="agentos-tc-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-tc-parent" style="width:130px" placeholder="父 agent" />
        <input class="aos-input" id="agentos-tc-child" style="width:130px" placeholder="子 agent" />
        <input class="aos-input" id="agentos-tc-pscore" type="number" style="width:90px" placeholder="父分(0=自动)" />
        <input class="aos-input" id="agentos-tc-cscore" type="number" style="width:90px" placeholder="子分(0=自动)" />
        <button class="aos-btn primary" id="agentos-tc-record">登记天花板</button></div>
      <div class="aos-grid">${(trustCeilingState?.items ?? []).slice(0, 8).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.status !== "ok" ? "⚠ " : ""}${esc(i.parentAgent)} → ${esc(i.childAgent)}
        · 父 ${i.parentScore} 子 ${i.childScore} 有效 ${i.effectiveScore} · ${esc(i.status)}
        <button class="aos-btn" data-agentos-tc-delete="${esc(i.id)}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无天花板登记</div>`}</div>
      <div class="aos-grid">${(trustCeilingState?.chain ?? []).slice(0, 8).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.violation ? "⛔ " : "链 "}${esc(i.parentAgent)} → ${esc(i.childAgent)}
        · 父 ${i.parentScore} 子 ${i.childScore} 有效 ${i.effectiveScore}</div></div>`).join("")}</div>
      ${trustCeilingOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(trustCeilingOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>SIEM CloudEvents 导出（§21）</h3>
      <div class="aos-sub">决策日志导出 CloudEvents 1.0 JSONL 供外部安全平台摄入，脱敏+哈希落账。</div>
      <div class="aos-meta">${esc(siemExportState?.note ?? "")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-se-days" type="number" style="width:80px"
          value="${siemExportState?.policy.windowDays ?? 7}" title="窗口天数" />
        <input class="aos-input" id="agentos-se-max" type="number" style="width:90px"
          value="${siemExportState?.policy.maxEvents ?? 500}" title="事件上限" />
        <label class="aos-check"><input id="agentos-se-redact" type="checkbox"
          ${siemExportState?.policy.redact ? "checked" : ""} /> 脱敏</label>
        <button class="aos-btn" id="agentos-se-save">保存</button>
        <button class="aos-btn primary" id="agentos-se-run">导出并保存为产物</button></div>
      ${siemExportState?.jsonl ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(siemExportState.jsonl.slice(0, 4000))}</pre>` : `<div class="aos-empty">窗口内暂无决策日志</div>`}
      ${siemExportOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:120px;overflow:auto">${esc(siemExportOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>法规映射证据包（§21，OWASP ASI01-10）</h3>
      <div class="aos-sub">按 ASI01-10 汇总现有控制与证据计数生成合规报告，无证据项标缺口。</div>
      <div class="aos-meta">${esc(compliancePackState?.note ?? "")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-cp-min" type="number" style="width:90px"
          value="${compliancePackState?.policy.minEvidence ?? 1}" title="达标证据数" />
        <button class="aos-btn" id="agentos-cp-save">保存</button>
        <button class="aos-btn primary" id="agentos-cp-export">生成并保存为产物</button></div>
      <div class="aos-grid">${(compliancePackState?.items ?? []).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.status === "covered" ? "✅" : "⚠"} ${esc(i.id)} ${esc(i.title)}
        <br>控制：${esc(i.controls)} · 证据 ${i.evidence}</div></div>`).join("")
        || `<div class="aos-empty">暂无映射</div>`}</div>
      ${compliancePackOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(compliancePackOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>审批随状态持久化回放（§21）</h3>
      <div class="aos-sub">检查点不含审批门：恢复后未决门回放提醒，逾期去重提醒、过期自动失效。</div>
      <div class="aos-meta">${esc(approvalReplayState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ar-enabled" type="checkbox"
          ${approvalReplayState?.policy.enabled ? "checked" : ""} /> 启用回放扫描</label>
        <input class="aos-input" id="agentos-ar-hours" type="number" style="width:80px"
          value="${approvalReplayState?.policy.remindHours ?? 24}" title="提醒间隔小时" />
        <label class="aos-check"><input id="agentos-ar-expire" type="checkbox"
          ${approvalReplayState?.policy.autoExpire ? "checked" : ""} /> 过期自动失效</label>
        <button class="aos-btn" id="agentos-ar-save">保存</button>
        <button class="aos-btn primary" id="agentos-ar-scan">回放扫描</button></div>
      <div class="aos-grid">${(approvalReplayState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.replayStatus === "expired" ? "⛔" : i.replayStatus === "overdue" ? "⚠" : i.replayStatus === "pending" ? "⏳" : "·"}
        ${esc(i.title)}（目标 ${esc(i.goalTitle || "-")}）· ${esc(i.replayStatus)} · 已等待 ${i.ageHours}h · 检查点 ${i.checkpoints} 个</div></div>`).join("")
        || `<div class="aos-empty">暂无审批门</div>`}</div>
      ${approvalReplayOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(approvalReplayOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>状态历史确定性对比（§21）</h3>
      <div class="aos-sub">两检查点快照确定性 diff（节点/变量/待办/预算/事件水位），同快照对必同哈希。</div>
      <div class="aos-meta">${esc(stateHistoryState?.note ?? "")}</div>
      <div class="aos-row">
        <select class="aos-select" id="agentos-sh-from">
          ${(stateHistoryState?.checkpoints ?? []).map((c) => `<option value="${esc(c.id)}">${esc(c.label)}</option>`).join("")}</select>
        <span class="aos-meta">→</span>
        <select class="aos-select" id="agentos-sh-to">
          ${(stateHistoryState?.checkpoints ?? []).map((c) => `<option value="${esc(c.id)}">${esc(c.label)}</option>`).join("")}</select>
        <button class="aos-btn primary" id="agentos-sh-compare">对比所选</button></div>
      <div class="aos-grid">${(stateHistoryState?.changes ?? []).slice(0, 30).map((c) =>
        `<div class="aos-item"><div class="aos-meta">${esc(c)}</div></div>`).join("")
        || `<div class="aos-empty">暂无变化或检查点不足两个（默认对比最近两个）</div>`}</div>
      ${stateHistoryOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(stateHistoryOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>兼容性承诺登记（§21）</h3>
      <div class="aos-sub">模板/技能/契约/工具版本兼容矩阵，semver 范围校验，破坏性变更列影响面。</div>
      <div class="aos-meta">${esc(compatRegistryState?.note ?? "")}</div>
      <div class="aos-row">
        <select class="aos-select" id="agentos-cr-kind">
          <option value="template">模板</option><option value="skill">技能</option>
          <option value="contract">契约</option><option value="tool">工具</option></select>
        <input class="aos-input" id="agentos-cr-name" style="width:140px" placeholder="名称（如 peer）" />
        <input class="aos-input" id="agentos-cr-version" style="width:90px" placeholder="版本 1.2.3" />
        <input class="aos-input" id="agentos-cr-range" style="width:120px" placeholder="兼容范围 ^1.0.0" />
        <label class="aos-check"><input id="agentos-cr-breaking" type="checkbox" /> 破坏性</label>
        <button class="aos-btn primary" id="agentos-cr-add">登记</button></div>
      <div class="aos-grid">${(compatRegistryState?.items ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.breaking ? "💥 " : ""}${esc(i.kind)}「${esc(i.name)}」${esc(i.version)}
        · 兼容 ${esc(i.compatRange)} ${i.selfCompatible ? "✅" : "⚠ 不满足自身范围"} · 影响 ${i.impact} 处
        ${i.note ? `· ${esc(i.note)}` : ""}
        <button class="aos-btn" data-agentos-cr-delete="${esc(i.id)}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无兼容登记</div>`}</div>
      ${compatRegistryOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(compatRegistryOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>委托撤销级联（§22）</h3>
      <div class="aos-sub">暂停某 agent 级联撤销其下游全部委托与信任天花板，无关 agent 不受影响。</div>
      <div class="aos-meta">${esc(delegationRevokeState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-dr-enabled" type="checkbox"
          ${delegationRevokeState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <label class="aos-check"><input id="agentos-dr-ceiling" type="checkbox"
          ${delegationRevokeState?.policy.cascadeCeiling ? "checked" : ""} /> 连带天花板置 blocked</label>
        <button class="aos-btn" id="agentos-dr-save">保存</button></div>
      <div class="aos-grid">${(delegationRevokeState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${esc(i.agent)} · 下游 ${i.downstream} 个（${esc(i.affected.join("、"))}）
        <button class="aos-btn" data-agentos-dr-revoke="${esc(i.agent)}">暂停并级联撤销</button></div></div>`).join("")
        || `<div class="aos-empty">无生效委托链</div>`}</div>
      ${delegationRevokeOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(delegationRevokeOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>工具输出 effects（§22）</h3>
      <div class="aos-sub">工具输出回 agent 前检查：redact 掩码放行 / suppress 整段扣留 / interrupt 敏感行截断（接 file_read/http_get）。</div>
      <div class="aos-meta">${esc(outputGuardState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-og-enabled" type="checkbox"
          ${outputGuardState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <select class="aos-select" id="agentos-og-effect">
          ${["redact", "suppress", "interrupt"].map((e) => `<option value="${e}" ${outputGuardState?.policy.effect === e ? "selected" : ""}>${e}</option>`).join("")}</select>
        <button class="aos-btn" id="agentos-og-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-og-sample" style="flex:1;width:auto" placeholder="试处理样本（如 token=xxx 的输出）" />
        <button class="aos-btn" id="agentos-og-test">试处理</button></div>
      ${outputGuardState?.preview ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(outputGuardState.preview.slice(0, 3000))}</pre>` : ""}
      ${outputGuardOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(outputGuardOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>影子 agent 发现（§22）</h3>
      <div class="aos-sub">活动主体与身份登记册对账，未登记就在活动的主体报警并可一键补登记。</div>
      <div class="aos-meta">${esc(shadowAgentState?.note ?? "")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-sa-min" type="number" style="width:90px"
          value="${shadowAgentState?.policy.minActivity ?? 1}" title="最低活动次数" />
        <button class="aos-btn" id="agentos-sa-save">保存</button>
        <button class="aos-btn primary" id="agentos-sa-register-all">全部补登记</button></div>
      <div class="aos-grid">${(shadowAgentState?.items ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">👤 ${esc(i.subject)}（${esc(i.source)} · 活动 ${i.activity} 次）
        <button class="aos-btn" data-agentos-sa-register="${esc(i.subject)}">补登记</button></div></div>`).join("")
        || `<div class="aos-empty">无影子 agent</div>`}</div>
      ${shadowAgentOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(shadowAgentOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>轨迹循环/漂移实时检测（§22）</h3>
      <div class="aos-sub">同工具同参数窗口内重复达阈值=循环（闸口实时报警/拦截）；近期工具集合偏离基线=漂移。</div>
      <div class="aos-meta">${esc(trajectoryWatchState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-tw-enabled" type="checkbox"
          ${trajectoryWatchState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-tw-threshold" type="number" style="width:80px"
          value="${trajectoryWatchState?.policy.repeatThreshold ?? 3}" title="重复阈值" />
        <input class="aos-input" id="agentos-tw-window" type="number" style="width:80px"
          value="${trajectoryWatchState?.policy.windowMinutes ?? 60}" title="窗口分钟" />
        <label class="aos-check"><input id="agentos-tw-block" type="checkbox"
          ${trajectoryWatchState?.policy.blockOnLoop ? "checked" : ""} /> 循环拦截</label>
        <input class="aos-input" id="agentos-tw-drift" type="number" step="0.1" style="width:80px"
          value="${trajectoryWatchState?.policy.driftThreshold ?? 0.5}" title="漂移阈值 0-1" />
        <button class="aos-btn" id="agentos-tw-save">保存</button>
        <button class="aos-btn" id="agentos-tw-scan">扫描轨迹</button></div>
      <div class="aos-meta">窗口调用 ${trajectoryWatchState?.recentCalls ?? 0} 次 · 基线 ${trajectoryWatchState?.baselineCalls ?? 0} 次 · 漂移分 ${trajectoryWatchState?.drift ?? 0} · 历史报警 ${trajectoryWatchState?.alerts ?? 0} 次</div>
      <div class="aos-grid">${(trajectoryWatchState?.loops ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🔁 ${esc(i.tool)} ×${i.count} · ${esc(i.args)}</div></div>`).join("")
        || `<div class="aos-empty">窗口内无轨迹循环</div>`}</div>
      ${trajectoryWatchOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(trajectoryWatchOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>技能注册表访问控制（§22）</h3>
      <div class="aos-sub">每目标可用技能白名单+版本上限；启用默认拒绝后无授权技能不进匹配结果，判定记审计。</div>
      <div class="aos-meta">${esc(skillAccessState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ska-enabled" type="checkbox"
          ${skillAccessState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <label class="aos-check"><input id="agentos-ska-deny" type="checkbox"
          ${skillAccessState?.policy.defaultDeny ? "checked" : ""} /> 默认拒绝</label>
        <button class="aos-btn" id="agentos-ska-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-ska-scope" style="width:150px" placeholder="范围（空=全局*，或目标ID）" />
        <input class="aos-input" id="agentos-ska-skill" style="width:150px" placeholder="技能名" />
        <input class="aos-input" id="agentos-ska-maxver" type="number" style="width:90px" placeholder="版本上限0=不限" />
        <button class="aos-btn primary" id="agentos-ska-grant">授权</button></div>
      <div class="aos-grid">${(skillAccessState?.skills ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.allowedGlobal ? "✅" : "⛔"} ${esc(i.name)} v${i.version}${i.enabled ? "" : "（已停用）"}</div></div>`).join("")
        || `<div class="aos-empty">注册表暂无技能</div>`}</div>
      <div class="aos-grid">${(skillAccessState?.grants ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🔑 ${esc(i.scope)} → ${esc(i.skill)}（版本≤${i.maxVersion || "不限"}）
        <button class="aos-btn" data-agentos-ska-delete="${esc(i.id)}">删</button></div></div>`).join("")}</div>
      ${skillAccessOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(skillAccessOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>沙箱快照 fork（§22）</h3>
      <div class="aos-sub">检查点 fork 为新目标并行试跑（节点/变量/待办复制，依赖重映射），原目标不受影响。</div>
      <div class="aos-meta">${esc(snapshotForkState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-sf-enabled" type="checkbox"
          ${snapshotForkState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <label class="aos-check"><input id="agentos-sf-todos" type="checkbox"
          ${snapshotForkState?.policy.copyTodos ? "checked" : ""} /> 复制待办</label>
        <button class="aos-btn" id="agentos-sf-save">保存</button></div>
      <div class="aos-row">
        <select class="aos-select" id="agentos-sf-checkpoint">
          ${(snapshotForkState?.checkpoints ?? []).map((c) => `<option value="${esc(c.id)}">${esc(c.label)}</option>`).join("")}</select>
        <input class="aos-input" id="agentos-sf-suffix" style="width:130px" placeholder="新目标后缀（默认 fork）" />
        <button class="aos-btn primary" id="agentos-sf-run">Fork 为新目标</button></div>
      <div class="aos-grid">${(snapshotForkState?.forks ?? []).slice(0, 8).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🍴 检查点「${esc(i.checkpointLabel)}」→ 新目标 ${esc(i.newGoalId.slice(0, 8))}…（${i.nodeCount} 节点）</div></div>`).join("")
        || `<div class="aos-empty">暂无 fork 记录</div>`}</div>
      ${snapshotForkOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(snapshotForkOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>治理成熟度评分（§22）</h3>
      <div class="aos-sub">各控制维度启用率+证据量合成 0-100 分与 L1-L5，输出补齐清单，可导出报告产物。</div>
      <div class="aos-meta">${esc(maturityState?.note ?? "")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-mt-target" type="number" style="width:80px"
          value="${maturityState?.policy.targetLevel ?? 3}" title="目标等级 L1-L5" />
        <button class="aos-btn" id="agentos-mt-save">保存目标</button>
        <button class="aos-btn primary" id="agentos-mt-export">导出报告为产物</button></div>
      <div class="aos-grid">${(maturityState?.dimensions ?? []).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.ratio >= 0.6 ? "✅" : "⚠"} ${esc(i.name)} · 控制 ${i.controlsOn}/${i.controlsTotal} · 证据 ${i.evidence} · 达成 ${Math.round(i.ratio * 100)}%</div></div>`).join("")
        || `<div class="aos-empty">暂无维度数据</div>`}</div>
      <div class="aos-grid">${(maturityState?.gaps ?? []).slice(0, 10).map((g) =>
        `<div class="aos-item"><div class="aos-meta">补齐：${esc(g)}</div></div>`).join("")}</div>
      ${maturityOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(maturityOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>风险登记→政策映射（§22）</h3>
      <div class="aos-sub">风险条目关联政策键：政策启用=已缓解，关闭/不存在=未缓解自动显形，高危优先。</div>
      <div class="aos-meta">${esc(riskRegisterState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-rr-enabled" type="checkbox"
          ${riskRegisterState?.policy.enabled ? "checked" : ""} /> 启用报警</label>
        <label class="aos-check"><input id="agentos-rr-alert" type="checkbox"
          ${riskRegisterState?.policy.alertOnUnmitigated ? "checked" : ""} /> 高危未缓解报警</label>
        <button class="aos-btn" id="agentos-rr-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-rr-title" style="width:160px" placeholder="风险标题" />
        <select class="aos-select" id="agentos-rr-severity">
          <option value="critical">critical</option><option value="high" selected>high</option>
          <option value="medium">medium</option><option value="low">low</option></select>
        <input class="aos-input" id="agentos-rr-policy" style="width:170px" placeholder="政策键（如 tool_guard_policy）" />
        <input class="aos-input" id="agentos-rr-control" style="width:150px" placeholder="控制说明" />
        <button class="aos-btn primary" id="agentos-rr-add">登记</button></div>
      <div class="aos-grid">${(riskRegisterState?.items ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.status === "mitigated" ? "✅" : "⛔"} [${esc(i.severity)}] ${esc(i.title)}
        · ${esc(i.policyKey)} · ${esc(i.status)}${i.control ? ` · ${esc(i.control)}` : ""}
        <button class="aos-btn" data-agentos-rr-delete="${esc(i.id)}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无风险登记</div>`}</div>
      ${riskRegisterOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(riskRegisterOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>活动谱系时间机器（§22）</h3>
      <div class="aos-sub">按事件 seq 重构历史状态视图：最近检查点快照为基线+事件增量回放，只读不改状态。</div>
      <div class="aos-meta">${esc(timeMachineState?.note ?? "")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-tm-seq" type="number" style="width:110px"
          value="${timeMachineState?.maxSeq ?? 0}" title="目标事件 seq" />
        <input class="aos-input" id="agentos-tm-max" type="number" style="width:90px"
          value="${timeMachineState?.policy.maxDeltaEvents ?? 100}" title="增量事件上限" />
        <button class="aos-btn" id="agentos-tm-save">保存</button>
        <button class="aos-btn primary" id="agentos-tm-replay">回放到该时点</button></div>
      ${timeMachineState?.view ? `<div class="aos-meta">基线「${esc(timeMachineState.view.baseLabel)}」水位 ${timeMachineState.view.baseSeq}
        → seq ${timeMachineState.view.targetSeq} · 推断状态 ${esc(timeMachineState.view.inferredGoalStatus)}
        · ${(timeMachineState.view.kindCounts ?? []).map((k) => `${esc(k.kind)}×${k.count}`).join("、")}</div>
      <div class="aos-grid">${(timeMachineState.view.deltaEvents ?? []).slice(0, 20).map((e) =>
        `<div class="aos-item"><div class="aos-meta">#${e.seq} ${esc(e.kind)} · ${esc(e.payload)}</div></div>`).join("")}</div>` : ""}
      ${timeMachineOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(timeMachineOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>响应前置声明门（§22）</h3>
      <div class="aos-sub">节点产出须含声明/披露标记才落 done；缺失扣留待人工补声明放行或丢弃。</div>
      <div class="aos-meta">${esc(declarationGateState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-dg-enabled" type="checkbox"
          ${declarationGateState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-dg-markers" style="flex:1;width:auto"
          value="${esc((declarationGateState?.policy.markers ?? []).join(","))}" title="声明标记（逗号分隔）" />
        <input class="aos-input" id="agentos-dg-min" type="number" style="width:90px"
          value="${declarationGateState?.policy.minChars ?? 0}" title="短产出豁免字数（0=不豁免）" />
        <button class="aos-btn" id="agentos-dg-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-dg-sample" style="flex:1;width:auto" placeholder="试判样本（是否含声明标记）" />
        <button class="aos-btn" id="agentos-dg-check">试判</button></div>
      <div class="aos-grid">${(declarationGateState?.holds ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">⏸ ${esc(i.goalTitle || "-")} / ${esc(i.nodeTitle || "-")} · ${esc(i.preview)}
        <button class="aos-btn" data-agentos-dg-release="${esc(i.id)}">补声明放行</button>
        <button class="aos-btn" data-agentos-dg-discard="${esc(i.id)}">丢弃</button></div></div>`).join("")
        || `<div class="aos-empty">无扣留产出</div>`}</div>
      ${declarationGateOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(declarationGateOut.slice(0, 2000))}</pre>` : ""}
    </section>

    <section class="aos-card"><h3>证据门记忆晋升（§23）</h3>
      <div class="aos-sub">长期记忆写入门：可信来源白名单+分级佐证（共享双证据/政策强来源），通过生成哈希回执。</div>
      <div class="aos-meta">${esc(evidenceMemoryState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-em-enabled" type="checkbox"
          ${evidenceMemoryState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-em-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-em-claim" style="flex:2;width:auto" placeholder="记忆主张" />
        <select class="aos-select" id="agentos-em-scope">
          <option value="episodic_local">本地情景</option>
          <option value="shared_swarm">共享</option>
          <option value="policy_memory">政策</option></select></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-em-sources" style="flex:1;width:auto" placeholder="来源（tool_output/verified_test/sealed_user/external_doc，逗号分隔）" />
        <input class="aos-input" id="agentos-em-evidence" style="flex:1;width:auto" placeholder="证据哈希（逗号分隔）" />
        <button class="aos-btn primary" id="agentos-em-submit">提交晋升</button></div>
      <div class="aos-grid">${(evidenceMemoryState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.status === "promoted" ? "✅" : "⛔"} [${esc(i.scope)}] ${esc(i.claim)}
        · 来源 ${esc(i.sources)}${i.receipt ? ` · 回执 ${esc(i.receipt.slice(0, 12))}…` : ""}</div></div>`).join("")
        || `<div class="aos-empty">暂无晋升记录</div>`}</div>
      ${evidenceMemoryOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(evidenceMemoryOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>压缩钉住不变量（§23）</h3>
      <div class="aos-sub">关键契约钉住不被上下文压缩驱逐（token 预算内）；驱逐-重取循环达阈值报警活锁。</div>
      <div class="aos-meta">${esc(compactionPinState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-cpn-enabled" type="checkbox"
          ${compactionPinState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-cpn-budget" type="number" style="width:100px"
          value="${compactionPinState?.policy.maxPinnedTokens ?? 4000}" title="钉住 token 预算" />
        <input class="aos-input" id="agentos-cpn-cycle" type="number" style="width:80px"
          value="${compactionPinState?.policy.cycleThreshold ?? 3}" title="循环报警阈值" />
        <button class="aos-btn" id="agentos-cpn-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-cpn-label" style="width:150px" placeholder="钉住标签" />
        <input class="aos-input" id="agentos-cpn-content" style="flex:1;width:auto" placeholder="不可驱逐的契约/规格内容" />
        <button class="aos-btn primary" id="agentos-cpn-add">钉住</button></div>
      <div class="aos-grid">${(compactionPinState?.pins ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.livelock ? "⛔" : "📌"} ${esc(i.label)} · 约 ${i.tokens} token · 重取 ${i.cycles} 次 · ${esc(i.preview)}
        <button class="aos-btn" data-agentos-cpn-reacquire="${esc(i.id)}">记重取</button>
        <button class="aos-btn" data-agentos-cpn-remove="${esc(i.id)}">解除</button></div></div>`).join("")
        || `<div class="aos-empty">暂无钉住项</div>`}</div>
      ${compactionPinOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(compactionPinOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>升级先例记忆（§23）</h3>
      <div class="aos-sub">评审旧决定登记为先例，新审批标题命中关键词时建议复用（仅建议不自动批）。</div>
      <div class="aos-meta">${esc(escalationMemoryState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-esm-enabled" type="checkbox"
          ${escalationMemoryState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-esm-min" type="number" style="width:80px"
          value="${escalationMemoryState?.policy.minOverlap ?? 1}" title="最低命中关键词数" />
        <button class="aos-btn" id="agentos-esm-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-esm-keywords" style="width:180px" placeholder="先例关键词（逗号分隔）" />
        <select class="aos-select" id="agentos-esm-decision">
          <option value="approve">approve</option>
          <option value="reject">reject</option></select>
        <input class="aos-input" id="agentos-esm-reason" style="flex:1;width:auto" placeholder="决定理由" />
        <button class="aos-btn primary" id="agentos-esm-add">登记先例</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-esm-title" style="flex:1;width:auto" placeholder="待匹配审批标题" />
        <button class="aos-btn" id="agentos-esm-match">匹配先例</button></div>
      <div class="aos-grid">${(escalationMemoryState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.matched ? "🎯" : "·"} ${esc(i.keywords)} → ${esc(i.decision)}
        ${i.reason ? `· ${esc(i.reason)}` : ""} · 已参考 ${i.applied} 次
        <button class="aos-btn" data-agentos-esm-delete="${esc(i.id)}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无评审先例</div>`}</div>
      ${escalationMemoryOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(escalationMemoryOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>文件内容护栏扫描（§23）</h3>
      <div class="aos-sub">file_read 读到的内容（不止参数）过密钥/注入话术/自定义标记扫描，按警告/脱敏/拦截处置。</div>
      <div class="aos-meta">${esc(fileContentGuardState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-fcg-enabled" type="checkbox"
          ${fileContentGuardState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <select class="aos-select" id="agentos-fcg-action">
          <option value="warn" ${fileContentGuardState?.policy.action === "warn" ? "selected" : ""}>warn 警告</option>
          <option value="redact" ${fileContentGuardState?.policy.action === "redact" ? "selected" : ""}>redact 脱敏</option>
          <option value="block" ${fileContentGuardState?.policy.action === "block" ? "selected" : ""}>block 拦截</option></select>
        <input class="aos-input" id="agentos-fcg-markers" style="flex:1;width:auto"
          value="${esc((fileContentGuardState?.policy.extraMarkers ?? []).join(","))}" placeholder="自定义标记（逗号分隔）" />
        <button class="aos-btn" id="agentos-fcg-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-fcg-sample" style="flex:1;width:auto" placeholder="试扫样本内容" />
        <button class="aos-btn" id="agentos-fcg-scan">试扫</button></div>
      <div class="aos-grid">${(fileContentGuardState?.scans ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🛡 ${esc(i.source)} · 命中 [${esc(i.categories)}] · ${esc(i.action)}</div></div>`).join("")
        || `<div class="aos-empty">暂无内容命中记录</div>`}</div>
      ${fileContentGuardOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(fileContentGuardOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>产出溯源凭证（§23）</h3>
      <div class="aos-sub">产物附生成来源/模型/内容哈希/五级置信 manifest（C2PA 形态）；节点完成可自动签发，可按内容校验。</div>
      <div class="aos-meta">${esc(provenanceState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-prov-enabled" type="checkbox"
          ${provenanceState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <label class="aos-check"><input id="agentos-prov-auto" type="checkbox"
          ${provenanceState?.policy.autoOnComplete ? "checked" : ""} /> 节点完成自动签发</label>
        <input class="aos-input" id="agentos-prov-issuer" style="width:130px"
          value="${esc(provenanceState?.policy.issuer ?? "AgentOS")}" title="签发者" />
        <button class="aos-btn" id="agentos-prov-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-prov-title" style="width:150px" placeholder="产物标题" />
        <input class="aos-input" id="agentos-prov-model" style="width:130px" placeholder="生成模型" />
        <label class="aos-check"><input id="agentos-prov-reviewed" type="checkbox" /> 已人工复核</label></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-prov-content" style="flex:1;width:auto" placeholder="产物内容（签发/校验）" />
        <button class="aos-btn primary" id="agentos-prov-issue">签发凭证</button>
        <button class="aos-btn" id="agentos-prov-verify">校验内容</button></div>
      <div class="aos-grid">${(provenanceState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🏷 ${esc(i.title || "-")} · 置信 ${i.confidence}/5
        · ${esc(i.model || "未知模型")} · 哈希 ${esc(i.contentHash.slice(0, 12))}…${i.goalTitle ? ` · ${esc(i.goalTitle)}` : ""}</div></div>`).join("")
        || `<div class="aos-empty">暂无溯源凭证</div>`}</div>
      ${provenanceOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(provenanceOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>迭代级自动检查点（§23）</h3>
      <div class="aos-sub">节点每完成一步自动快照目标状态（当前选中目标），保留上限自动修剪，恢复前可校验哈希。</div>
      <div class="aos-meta">${esc(iterationCheckpointState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-icp-enabled" type="checkbox"
          ${iterationCheckpointState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-icp-every" type="number" style="width:90px"
          value="${iterationCheckpointState?.policy.everyNCompletions ?? 1}" title="每 N 次完成存一次" />
        <input class="aos-input" id="agentos-icp-keep" type="number" style="width:90px"
          value="${iterationCheckpointState?.policy.keepLast ?? 20}" title="每目标保留最近个数" />
        <button class="aos-btn" id="agentos-icp-save">保存</button>
        <button class="aos-btn primary" id="agentos-icp-now">立即存迭代检查点</button>
        <button class="aos-btn" id="agentos-icp-verify">校验最近快照</button></div>
      <div class="aos-grid">${(iterationCheckpointState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">⏱ 迭代 #${i.seqNo} · 哈希 ${esc(i.snapshotHash.slice(0, 12))}…
        · ${new Date(i.createdAtMs).toLocaleString()}</div></div>`).join("")
        || `<div class="aos-empty">当前目标暂无迭代检查点</div>`}</div>
      ${iterationCheckpointOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(iterationCheckpointOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>团队记忆空间（§23）</h3>
      <div class="aos-sub">按目标建共享记忆空间：主人目标全权，被授权目标按 read/write 访问，条目落长期记忆。</div>
      <div class="aos-meta">${esc(teamMemoryState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-tmem-enabled" type="checkbox"
          ${teamMemoryState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-tmem-save">保存</button>
        <input class="aos-input" id="agentos-tmem-name" style="flex:1;width:auto" placeholder="新空间名（主人=当前选中目标）" />
        <button class="aos-btn primary" id="agentos-tmem-create">建空间</button></div>
      <div class="aos-grid">${(teamMemoryState?.spaces ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">👥 ${esc(i.name)} · 主人 ${esc(i.ownerGoalTitle || i.ownerGoalId)}
        · 条目 ${i.entryCount} · 授权 ${i.grantCount} · id ${esc(i.id.slice(0, 8))}…</div></div>`).join("")
        || `<div class="aos-empty">暂无记忆空间</div>`}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-tmem-space" style="width:170px" placeholder="空间 id" />
        <input class="aos-input" id="agentos-tmem-goal" style="width:170px" placeholder="目标 id（授权对象，留空=当前）" />
        <select class="aos-select" id="agentos-tmem-access">
          <option value="read">read</option><option value="write">write</option></select>
        <button class="aos-btn" id="agentos-tmem-grant">授权</button>
        <button class="aos-btn" id="agentos-tmem-revoke">撤销</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-tmem-content" style="flex:1;width:auto" placeholder="写入空间的记忆条目（以当前目标身份）" />
        <button class="aos-btn primary" id="agentos-tmem-write">写入条目</button></div>
      <div class="aos-grid">${(teamMemoryState?.entries ?? []).slice(0, 8).map((i) =>
        `<div class="aos-item"><div class="aos-meta">· ${esc(i.title)} — ${esc(i.preview)}</div></div>`).join("")}</div>
      ${teamMemoryOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(teamMemoryOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>共享看板漂移预算（§23）</h3>
      <div class="aos-sub">节点间共享看板（当前选中目标）：消息上限+离题连串熔断，锚点默认取目标标题/输入分词。</div>
      <div class="aos-meta">${esc(boardDriftState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-board-enabled" type="checkbox"
          ${boardDriftState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-board-max" type="number" style="width:90px"
          value="${boardDriftState?.policy.maxMessagesPerGoal ?? 100}" title="每目标消息上限" />
        <input class="aos-input" id="agentos-board-streak" type="number" style="width:90px"
          value="${boardDriftState?.policy.offTopicStreakLimit ?? 3}" title="离题连串熔断阈值" />
        <input class="aos-input" id="agentos-board-anchors" style="flex:1;width:auto"
          value="${esc((boardDriftState?.policy.anchorKeywords ?? []).join(","))}" placeholder="锚点词（逗号分隔，留空自动）" />
        <button class="aos-btn" id="agentos-board-save">保存</button></div>
      <div class="aos-meta">锚点：${esc((boardDriftState?.anchors ?? []).join("、") || "（无）")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-board-author" style="width:120px" placeholder="作者（节点名）" />
        <input class="aos-input" id="agentos-board-content" style="flex:1;width:auto" placeholder="看板消息" />
        <button class="aos-btn primary" id="agentos-board-post">发帖</button>
        <button class="aos-btn" id="agentos-board-reset">重置熔断</button></div>
      <div class="aos-grid">${(boardDriftState?.messages ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.onTopic ? "📌" : "⚠离题"} ${esc(i.author)}：${esc(i.preview)}</div></div>`).join("")
        || `<div class="aos-empty">看板暂无消息</div>`}</div>
      ${boardDriftOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(boardDriftOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>时间窗政策约束（§23）</h3>
      <div class="aos-sub">工具/政策仅在指定时段生效：登记键（工具名或 *）+起止时间，窗外调用在闸口拦截，支持跨午夜。</div>
      <div class="aos-meta">${esc(timeWindowState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-tw-enabled" type="checkbox"
          ${timeWindowState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-tw-tz" type="number" style="width:100px"
          value="${timeWindowState?.policy.tzOffsetMinutes ?? 480}" title="时区偏移分钟（东八区 480）" />
        <button class="aos-btn" id="agentos-tw-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-tw-key" style="width:150px" placeholder="工具键（如 file_write 或 *）" />
        <input class="aos-input" id="agentos-tw-start" style="width:90px" placeholder="起 09:00" />
        <input class="aos-input" id="agentos-tw-end" style="width:90px" placeholder="止 18:00" />
        <button class="aos-btn primary" id="agentos-tw-add">登记窗口</button>
        <button class="aos-btn" id="agentos-tw-check">试判当前时刻</button></div>
      <div class="aos-grid">${(timeWindowState?.items ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.activeNow ? "🟢窗内" : "⚪窗外"} ${esc(i.policyKey)}
        · ${String(Math.floor(i.startMin / 60)).padStart(2, "0")}:${String(i.startMin % 60).padStart(2, "0")}
        -${String(Math.floor(i.endMin / 60)).padStart(2, "0")}:${String(i.endMin % 60).padStart(2, "0")}
        <button class="aos-btn" data-agentos-tw-delete="${esc(i.id)}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无时间窗登记</div>`}</div>
      ${timeWindowOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(timeWindowOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>护栏治理汇总（§23）</h3>
      <div class="aos-sub">全部护栏检查单视图汇总：类别/工具聚合、政策启用清单、健康分，可导出报告附哈希。</div>
      <div class="aos-meta">${esc(governanceSummaryState?.note ?? "")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-gov-days" type="number" style="width:90px"
          value="${governanceSummaryState?.policy.windowDays ?? 7}" title="汇总窗口天数" />
        <button class="aos-btn" id="agentos-gov-save">保存窗口</button>
        <button class="aos-btn primary" id="agentos-gov-export">导出汇总报告</button></div>
      <div class="aos-meta">类别：${(governanceSummaryState?.byCategory ?? []).map((c) => `${esc(c.category)}×${c.count}`).join("、") || "无"}
        · 高频工具：${(governanceSummaryState?.topTools ?? []).slice(0, 5).map((t) => `${esc(t.tool)}×${t.count}`).join("、") || "无"}</div>
      <div class="aos-grid">${(governanceSummaryState?.policies ?? []).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.enabled ? "✅" : "⚪"} ${esc(i.name)}（${esc(i.key)}）</div></div>`).join("")}</div>
      <div class="aos-grid">${(governanceSummaryState?.recent ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">[${esc(i.category)}] ${esc(i.tool)} ${esc(i.action)} · ${esc(i.detail)}</div></div>`).join("")
        || `<div class="aos-empty">窗口内暂无护栏检查记录</div>`}</div>
      ${governanceSummaryOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:180px;overflow:auto">${esc(governanceSummaryOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>护栏成本预算（§24）</h3>
      <div class="aos-sub">护栏检查本身计成本：滚动窗口检查次数×单次估价，达告警线提醒，超限可拦截工具调用。</div>
      <div class="aos-meta">${esc(guardrailBudgetState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-gb-enabled" type="checkbox"
          ${guardrailBudgetState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-gb-limit" type="number" style="width:100px"
          value="${guardrailBudgetState?.policy.checkLimit ?? 10000}" title="窗口检查上限" />
        <input class="aos-input" id="agentos-gb-alert" type="number" style="width:80px"
          value="${guardrailBudgetState?.policy.alertPercent ?? 80}" title="告警百分比" />
        <label class="aos-check"><input id="agentos-gb-block" type="checkbox"
          ${guardrailBudgetState?.policy.blockWhenExceeded ? "checked" : ""} /> 超限拦截工具</label>
        <button class="aos-btn" id="agentos-gb-save">保存</button>
        <button class="aos-btn" id="agentos-gb-reset">重置预算</button></div>
      ${guardrailBudgetOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(guardrailBudgetOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>失败聚类洞察（§24）</h3>
      <div class="aos-sub">失败节点/看门狗/护栏拦截按归一化签名聚类，同类失败同簇追踪次数与首末出现。</div>
      <div class="aos-meta">${esc(failureClusterState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-fc-enabled" type="checkbox"
          ${failureClusterState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-fc-min" type="number" style="width:80px"
          value="${failureClusterState?.policy.minOccurrences ?? 2}" title="重复失败最低次数" />
        <button class="aos-btn" id="agentos-fc-save">保存</button>
        <button class="aos-btn primary" id="agentos-fc-run">重新聚类</button></div>
      <div class="aos-grid">${(failureClusterState?.items ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🧩 ×${i.occurrences} ${esc(i.label)} · 签名 ${esc(i.signature)}</div></div>`).join("")
        || `<div class="aos-empty">暂无重复失败簇（点重新聚类刷新）</div>`}</div>
      ${failureClusterOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(failureClusterOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>政策冲突/缺口分析（§24）</h3>
      <div class="aos-sub">确定性规则查政策配置冲突与缺口：登记未生效、双重处置、空标记启用、未映射风险等。</div>
      <div class="aos-meta">${esc(policyConflictState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-pc-enabled" type="checkbox"
          ${policyConflictState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-pc-save">保存</button>
        <button class="aos-btn primary" id="agentos-pc-scan">扫描冲突/缺口</button></div>
      <div class="aos-grid">${(policyConflictState?.findings ?? []).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.severity === "high" ? "⛔" : i.severity === "medium" ? "⚠" : "·"}
        [${esc(i.severity)}] ${esc(i.message)}</div></div>`).join("")
        || `<div class="aos-empty">未发现冲突或缺口</div>`}</div>
      ${policyConflictOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(policyConflictOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>延迟调度折扣窗（§24）</h3>
      <div class="aos-sub">后台/非紧急任务延至低价时段执行并估算节省；紧急任务与等待超上限不延迟。</div>
      <div class="aos-meta">${esc(deferredScheduleState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ds-enabled" type="checkbox"
          ${deferredScheduleState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-ds-start" type="number" style="width:80px"
          value="${deferredScheduleState?.policy.startMin ?? 0}" title="折扣窗起（分钟）" />
        <input class="aos-input" id="agentos-ds-end" type="number" style="width:80px"
          value="${deferredScheduleState?.policy.endMin ?? 360}" title="折扣窗止（分钟）" />
        <input class="aos-input" id="agentos-ds-discount" type="number" style="width:80px"
          value="${deferredScheduleState?.policy.discountPercent ?? 50}" title="折扣百分比" />
        <button class="aos-btn" id="agentos-ds-save">保存</button>
        <button class="aos-btn" id="agentos-ds-release">释放到期任务</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-ds-title" style="flex:1;width:auto" placeholder="后台任务标题" />
        <input class="aos-input" id="agentos-ds-cost" type="number" style="width:90px" placeholder="估算成本" />
        <label class="aos-check"><input id="agentos-ds-urgent" type="checkbox" /> 紧急</label>
        <button class="aos-btn primary" id="agentos-ds-enqueue">入队</button></div>
      <div class="aos-grid">${(deferredScheduleState?.jobs ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.status === "queued" ? "⏳" : i.status === "released" ? "▶" : "✖"}
        ${esc(i.title)} · ${esc(i.status)} · 估算节省 ${i.savings}</div></div>`).join("")
        || `<div class="aos-empty">暂无延迟任务</div>`}</div>
      ${deferredScheduleOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(deferredScheduleOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>审计直达轨迹（§24）</h3>
      <div class="aos-sub">护栏决策一键定位到背后的目标/节点运行轨迹（按时刻对齐节点轨迹与事件账本）。</div>
      <div class="aos-meta">${esc(auditTraceState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-at-enabled" type="checkbox"
          ${auditTraceState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-at-save">保存</button>
        <input class="aos-input" id="agentos-at-query" style="flex:1;width:auto"
          placeholder="工具/动作/关键词（空=最近决策）" />
        <button class="aos-btn primary" id="agentos-at-locate">直达轨迹</button></div>
      <div class="aos-grid">${(auditTraceState?.items ?? []).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🔗 ${esc(i.tool)} ${esc(i.action)} · ${esc(i.detail)}
        → 目标「${esc(i.goalTitle || "未对齐")}」节点「${esc(i.nodeTitle)}」${esc(i.traceStatus)}
        · 事件 ${esc(i.eventKind)} · 时差 ${i.deltaMs}ms</div></div>`).join("")
        || `<div class="aos-empty">输入关键词点「直达轨迹」定位</div>`}</div>
      ${auditTraceOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(auditTraceOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>上下文可移植包（§24）</h3>
      <div class="aos-sub">目标上下文（节点/todos/记忆）打包附哈希 manifest，可导入另一目标/机器继续；导入前校验哈希。</div>
      <div class="aos-meta">${esc(contextPackageState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-cp-enabled" type="checkbox"
          ${contextPackageState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <label class="aos-check"><input id="agentos-cp-todos" type="checkbox"
          ${contextPackageState?.policy.includeTodos ? "checked" : ""} /> 含 todos</label>
        <label class="aos-check"><input id="agentos-cp-memories" type="checkbox"
          ${contextPackageState?.policy.includeMemories ? "checked" : ""} /> 含记忆</label>
        <button class="aos-btn" id="agentos-cp-save">保存</button>
        <button class="aos-btn primary" id="agentos-cp-export">导出选中目标</button>
        <button class="aos-btn" id="agentos-cp-import">导入为新目标</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-cp-json" rows="3" style="flex:1"
        placeholder="导出包 JSON 显示于下方；导入时把包 JSON 粘贴到这里"></textarea></div>
      <div class="aos-grid">${(contextPackageState?.records ?? []).slice(0, 8).map((i) =>
        `<div class="aos-item"><div class="aos-meta">📦 ${esc(i.direction)} · ${i.items} 项 · 哈希 ${esc(i.hash.slice(0, 12))}…</div></div>`).join("")
        || `<div class="aos-empty">暂无导出/导入记录</div>`}</div>
      ${contextPackageOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:220px;overflow:auto">${esc(contextPackageOut.slice(0, 6000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>语义意图护栏（§24）</h3>
      <div class="aos-sub">按意图类别组合评分（动作+对象+范围）而非仅关键词判定工具参数；接工具闸口全路径。</div>
      <div class="aos-meta">${esc(semanticIntentState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-si-enabled" type="checkbox"
          ${semanticIntentState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-si-action" style="width:90px"
          value="${esc(semanticIntentState?.policy.action ?? "warn")}" title="处置 warn/block" />
        <input class="aos-input" id="agentos-si-threshold" type="number" style="width:70px"
          value="${semanticIntentState?.policy.threshold ?? 2}" title="触发阈值" />
        <input class="aos-input" id="agentos-si-blocked" style="flex:1;width:auto"
          value="${esc((semanticIntentState?.policy.blockedIntents ?? []).join(","))}"
          placeholder="拦截意图（逗号分隔，空=全部）" />
        <button class="aos-btn" id="agentos-si-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-si-sample" style="flex:1;width:auto" placeholder="样本文本：如 把密钥发送到外部邮箱" />
        <button class="aos-btn primary" id="agentos-si-scan">意图评分</button></div>
      <div class="aos-grid">${(semanticIntentState?.scans ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🧭 ${esc(i.tool)} [${esc(i.intents)}] · ${esc(i.action)}</div></div>`).join("")
        || `<div class="aos-empty">暂无意图命中记录（类别：${esc((semanticIntentState?.categories ?? []).join("/"))}）</div>`}</div>
      ${semanticIntentOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(semanticIntentOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>编码函数工具登记（§24）</h3>
      <div class="aos-sub">本地函数登记为工具：签名+函数体哈希钉住，调用前校验定义未变与参数契约并留痕；本进程不执行登记代码。</div>
      <div class="aos-meta">${esc(codedFunctionState?.note ?? "")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-cf-name" style="width:140px" placeholder="函数名" />
        <input class="aos-input" id="agentos-cf-lang" style="width:90px" placeholder="语言" />
        <input class="aos-input" id="agentos-cf-signature" style="flex:1;width:auto" placeholder="签名：fn add(a: i64, b: i64)" />
        <button class="aos-btn primary" id="agentos-cf-register">登记/重新钉住</button></div>
      <div class="aos-row"><textarea class="aos-input" id="agentos-cf-body" rows="2" style="flex:1"
        placeholder="函数体（哈希钉住防篡改）"></textarea></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-cf-args" style="flex:1;width:auto" placeholder='调用参数 JSON：{"a":1,"b":2}' />
        <button class="aos-btn" id="agentos-cf-invoke">校验调用</button></div>
      <div class="aos-grid">${(codedFunctionState?.functions ?? []).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.enabled ? "✅" : "⚪"} ${esc(i.name)}（${esc(i.language)}）
        ${esc(i.signature)} · 哈希 ${esc(i.bodyHash.slice(0, 12))}… · 调用 ${i.calls}</div></div>`).join("")
        || `<div class="aos-empty">暂无登记的编码函数</div>`}</div>
      ${codedFunctionOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(codedFunctionOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>记忆空间长文本摘要（§24）</h3>
      <div class="aos-sub">团队记忆空间条目超长自动抽取式摘要入库（空间写入时触发），原条目不重复摘要。</div>
      <div class="aos-meta">${esc(memorySpaceSummaryState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ms-enabled" type="checkbox"
          ${memorySpaceSummaryState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-ms-threshold" type="number" style="width:100px"
          value="${memorySpaceSummaryState?.policy.thresholdChars ?? 2000}" title="超长阈值（字）" />
        <input class="aos-input" id="agentos-ms-chars" type="number" style="width:90px"
          value="${memorySpaceSummaryState?.policy.summaryChars ?? 400}" title="摘要目标字数" />
        <button class="aos-btn" id="agentos-ms-save">保存</button>
        <button class="aos-btn primary" id="agentos-ms-run">立即摘要超长条目</button></div>
      <div class="aos-grid">${(memorySpaceSummaryState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">📝 ${esc(i.scope)} · ${i.origChars} 字 → ${i.summaryChars} 字</div></div>`).join("")
        || `<div class="aos-empty">暂无自动摘要记录</div>`}</div>
      ${memorySpaceSummaryOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(memorySpaceSummaryOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>护栏会话时间线（§24）</h3>
      <div class="aos-sub">单目标护栏触发全记录时间线：护栏决策+目标事件+审批门合并，按空闲间隔切分会话，可导出报告。</div>
      <div class="aos-meta">${esc(guardrailTimelineState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-gt-enabled" type="checkbox"
          ${guardrailTimelineState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-gt-gap" type="number" style="width:90px"
          value="${guardrailTimelineState?.policy.sessionGapMin ?? 30}" title="会话切分空闲分钟" />
        <button class="aos-btn" id="agentos-gt-save">保存</button>
        <button class="aos-btn primary" id="agentos-gt-export">导出时间线报告</button></div>
      <div class="aos-grid">${(guardrailTimelineState?.items ?? []).slice(0, 15).map((i) =>
        `<div class="aos-item"><div class="aos-meta">[会话 ${i.session}·${esc(i.category)}]
        ${esc(i.source)} ${esc(i.action)} · ${esc(i.detail)}</div></div>`).join("")
        || `<div class="aos-empty">暂无时间线记录</div>`}</div>
      ${guardrailTimelineOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:180px;overflow:auto">${esc(guardrailTimelineOut.slice(0, 4000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>轨迹级评估（§25）</h3>
      <div class="aos-sub">整条目标轨迹评分而非只评最终答复：完成率/失败/重复步确定性计分，结果标签分类。</div>
      <div class="aos-meta">${esc(traceEvalState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-te-enabled" type="checkbox"
          ${traceEvalState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-te-pass" type="number" step="0.1" style="width:80px"
          value="${traceEvalState?.policy.passScore ?? 0.7}" title="通过线" />
        <button class="aos-btn" id="agentos-te-save">保存</button>
        <button class="aos-btn primary" id="agentos-te-run">评估选中目标轨迹</button></div>
      <div class="aos-grid">${(traceEvalState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🎯 分 ${i.score} · ${esc(i.outcome)} · 节点 ${i.total} · 失败 ${i.failed}</div></div>`).join("")
        || `<div class="aos-empty">暂无轨迹评估记录</div>`}</div>
      ${traceEvalOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(traceEvalOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>成本效率分（§25）</h3>
      <div class="aos-sub">效率分=(基线成本×结果分)/实际成本，封顶 2.0；按节点类型做成本归因。</div>
      <div class="aos-meta">${esc(costEfficiencyState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ce-enabled" type="checkbox"
          ${costEfficiencyState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-ce-baseline" type="number" step="0.1" style="width:100px"
          value="${costEfficiencyState?.policy.baselineCost ?? 1}" title="基线成本" />
        <button class="aos-btn" id="agentos-ce-save">保存</button>
        <button class="aos-btn primary" id="agentos-ce-run">计算选中目标</button></div>
      <div class="aos-grid">${(costEfficiencyState?.byKind ?? []).map((i) =>
        `<div class="aos-item"><div class="aos-meta">💰 ${esc(i.kind)} · 节点 ${i.nodes}（完成 ${i.done}）· 成本 ${i.cost}</div></div>`).join("")
        || `<div class="aos-empty">选中目标后显示类型成本归因</div>`}</div>
      ${costEfficiencyOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(costEfficiencyOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>有状态护栏（§25）</h3>
      <div class="aos-sub">结合会话窗口护栏历史累计风险判定，多轮渐进试探累计达阈值处置；接工具闸口。</div>
      <div class="aos-meta">${esc(statefulGuardState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-sg-enabled" type="checkbox"
          ${statefulGuardState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-sg-action" style="width:90px"
          value="${esc(statefulGuardState?.policy.action ?? "warn")}" title="处置 warn/block" />
        <input class="aos-input" id="agentos-sg-window" type="number" style="width:80px"
          value="${statefulGuardState?.policy.windowMin ?? 30}" title="窗口分钟" />
        <input class="aos-input" id="agentos-sg-threshold" type="number" style="width:80px"
          value="${statefulGuardState?.policy.riskThreshold ?? 10}" title="风险阈值" />
        <button class="aos-btn" id="agentos-sg-save">保存</button>
        <button class="aos-btn primary" id="agentos-sg-scan">扫描累计风险</button></div>
      <div class="aos-grid">${(statefulGuardState?.scans ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🛡 ${esc(i.tool)} · 累计风险 ${i.risk} · ${esc(i.action)}</div></div>`).join("")
        || `<div class="aos-empty">暂无累计风险触发记录（当前风险 ${statefulGuardState?.risk ?? 0}）</div>`}</div>
      ${statefulGuardOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(statefulGuardOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>智能模型路由建议（§25）</h3>
      <div class="aos-sub">按任务复杂度/质量下限/预算建议 cheap/standard/premium 档位，估算相对全 premium 的节省；预算装不下自动降档。</div>
      <div class="aos-meta">${esc(modelRouteState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-mroute-enabled" type="checkbox"
          ${modelRouteState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-mroute-quality" type="number" step="0.1" style="width:80px"
          value="${modelRouteState?.policy.qualityFloor ?? 0.6}" title="质量下限 0-1（>0.8 不用 cheap）" />
        <input class="aos-input" id="agentos-mroute-budget" type="number" step="0.1" style="width:90px"
          value="${modelRouteState?.policy.budgetUsd ?? 0}" title="单目标预算美元（0=不限）" />
        <button class="aos-btn" id="agentos-mroute-save">保存</button>
        <button class="aos-btn primary" id="agentos-mroute-run">给选中目标建议档位</button></div>
      <div class="aos-grid">${(modelRouteState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🧭 ${esc(i.tier)} · 复杂度 ${i.complexity} · 估价 $${i.estCost} · 省 $${i.savings}</div></div>`).join("")
        || `<div class="aos-empty">暂无路由建议记录</div>`}</div>
      ${modelRouteOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(modelRouteOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>工具结果暂存预览（§25）</h3>
      <div class="aos-sub">大工具输出原文存产物，上下文只放预览+artifact 引用；接 file_read 返回路径，保留最近 N 份自动修剪。</div>
      <div class="aos-meta">${esc(toolStashState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-tstash-enabled" type="checkbox"
          ${toolStashState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-tstash-threshold" type="number" style="width:100px"
          value="${toolStashState?.policy.thresholdChars ?? 8000}" title="暂存阈值（字）" />
        <input class="aos-input" id="agentos-tstash-preview" type="number" style="width:90px"
          value="${toolStashState?.policy.previewChars ?? 800}" title="预览字数" />
        <input class="aos-input" id="agentos-tstash-keep" type="number" style="width:70px"
          value="${toolStashState?.policy.keepLast ?? 50}" title="保留份数" />
        <button class="aos-btn" id="agentos-tstash-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-tstash-tool" style="width:110px" placeholder="工具名" />
        <input class="aos-input" id="agentos-tstash-content" style="flex:1;width:auto" placeholder="手动暂存内容（试运行）" />
        <button class="aos-btn primary" id="agentos-tstash-put">暂存</button></div>
      <div class="aos-grid">${(toolStashState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🗄 ${esc(i.tool)} · 原文 ${i.origChars} 字 → 预览 ${i.previewChars} 字 · artifact:${esc(i.artifactId.slice(0, 8))}…</div></div>`).join("")
        || `<div class="aos-empty">暂无暂存记录</div>`}</div>
      ${toolStashOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(toolStashOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>提示版本自动识别对比（§25）</h3>
      <div class="aos-sub">节点提示哈希即版本（格式微调不算新版本），聚合完成率/平均成本，提示改动前后效果对比。</div>
      <div class="aos-meta">${esc(promptVersionState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-pver-enabled" type="checkbox"
          ${promptVersionState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-pver-min" type="number" style="width:80px"
          value="${promptVersionState?.policy.minNodes ?? 2}" title="对比最小样本" />
        <button class="aos-btn" id="agentos-pver-save">保存</button>
        <button class="aos-btn primary" id="agentos-pver-scan">扫描识别版本</button></div>
      <div class="aos-grid">${(promptVersionState?.items ?? []).slice(0, 12).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🏷 ${esc(i.label)} · 节点 ${i.nodes}（完成 ${i.done}/失败 ${i.failed}）· 完成率 ${i.doneRate} · 均成本 $${i.avgCost}</div></div>`).join("")
        || `<div class="aos-empty">暂无已识别提示版本（先扫描）</div>`}</div>
      ${promptVersionOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(promptVersionOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>下游失败影响图（§25）</h3>
      <div class="aos-sub">失败沿依赖图映射受影响下游：根因=无失败祖先的失败节点，先修根因，下游按深度列出。</div>
      <div class="aos-meta">${esc(failureImpactState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-fimpact-enabled" type="checkbox"
          ${failureImpactState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-fimpact-save">保存</button>
        <button class="aos-btn primary" id="agentos-fimpact-run">分析选中目标</button></div>
      <div class="aos-grid">${(failureImpactState?.roots ?? []).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🔴 根因 ${esc(i.title || i.nodeId)}</div></div>`).join("")}
        ${(failureImpactState?.impacted ?? []).slice(0, 15).map((i) =>
        `<div class="aos-item"><div class="aos-meta">↳ 深度 ${i.depth} · ${esc(i.title || i.nodeId)} · ${esc(i.status)}</div></div>`).join("")
        || ((failureImpactState?.roots ?? []).length ? "" : `<div class="aos-empty">选中目标无失败影响</div>`)}</div>
      ${failureImpactOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(failureImpactOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>网关美元预算硬停（§25）</h3>
      <div class="aos-sub">窗口美元花费达限在工具闸口硬停（成本账本为派发记录估价，单价在 token 预算卡配置）；按 provider 看节点成本。</div>
      <div class="aos-meta">${esc(gatewayBudgetState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-gwbud-enabled" type="checkbox"
          ${gatewayBudgetState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-gwbud-limit" type="number" step="1" style="width:90px"
          value="${gatewayBudgetState?.policy.limitUsd ?? 50}" title="窗口上限美元" />
        <input class="aos-input" id="agentos-gwbud-days" type="number" style="width:70px"
          value="${gatewayBudgetState?.policy.windowDays ?? 30}" title="窗口天数" />
        <input class="aos-input" id="agentos-gwbud-per" type="number" step="1" style="width:90px"
          value="${gatewayBudgetState?.policy.perProviderLimitUsd ?? 0}" title="单 provider 上限（0=不限）" />
        <button class="aos-btn" id="agentos-gwbud-save">保存</button>
        <button class="aos-btn primary" id="agentos-gwbud-check">检查预算</button></div>
      <div class="aos-grid">${(gatewayBudgetState?.providers ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.overLimit ? "🔴" : "💵"} ${esc(i.providerId)} · 节点 ${i.nodes} · 成本 $${i.cost}${i.overLimit ? "（超单 provider 上限）" : ""}</div></div>`).join("")
        || `<div class="aos-empty">暂无 provider 成本记录</div>`}</div>
      ${gatewayBudgetOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(gatewayBudgetOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>派生轨迹副本脱敏保留（§25）</h3>
      <div class="aos-sub">摘要/报告/轨迹摘要等派生副本与原轨迹同等治理：密钥扫描、就地脱敏、过期派生副本按保留期修剪（修剪需勾选）。</div>
      <div class="aos-meta">${esc(derivedCopyState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-dcopy-enabled" type="checkbox"
          ${derivedCopyState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-dcopy-days" type="number" style="width:80px"
          value="${derivedCopyState?.policy.retentionDays ?? 90}" title="保留天数" />
        <label class="aos-check"><input id="agentos-dcopy-redact" type="checkbox"
          ${derivedCopyState?.policy.autoRedact ? "checked" : ""} /> 自动脱敏</label>
        <label class="aos-check"><input id="agentos-dcopy-prune" type="checkbox"
          ${derivedCopyState?.policy.pruneExpired ? "checked" : ""} /> 修剪过期派生副本</label>
        <button class="aos-btn" id="agentos-dcopy-save">保存</button>
        <button class="aos-btn primary" id="agentos-dcopy-run">立即治理扫描</button></div>
      <div class="aos-grid">${(derivedCopyState?.last?.findings ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🧹 ${esc(i.source)} ${esc(i.id)}… · ${i.derived ? "派生副本" : "原件"} · 命中 ${esc(i.categories)}</div></div>`).join("")
        || (derivedCopyState?.scans ?? []).slice(0, 5).map((i) =>
        `<div class="aos-item"><div class="aos-meta">扫描 ${i.scanned} · 命中 ${i.flagged} · 脱敏 ${i.redacted} · 修剪 ${i.pruned}</div></div>`).join("")
        || `<div class="aos-empty">暂无派生副本治理记录</div>`}</div>
      ${derivedCopyOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(derivedCopyOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>成本美元告警（§25）</h3>
      <div class="aos-sub">滚动窗口美元花费达阈值告警（非 token 代理）：预警百分比先提醒，工具闸口顺带观测去重；只告警不拦截。</div>
      <div class="aos-meta">${esc(costAlertState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-calert-enabled" type="checkbox"
          ${costAlertState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-calert-hours" type="number" style="width:70px"
          value="${costAlertState?.policy.windowHours ?? 24}" title="窗口小时" />
        <input class="aos-input" id="agentos-calert-threshold" type="number" step="1" style="width:90px"
          value="${costAlertState?.policy.thresholdUsd ?? 10}" title="阈值美元" />
        <input class="aos-input" id="agentos-calert-warn" type="number" style="width:70px"
          value="${costAlertState?.policy.warnPercent ?? 80}" title="预警百分比" />
        <button class="aos-btn" id="agentos-calert-save">保存</button>
        <button class="aos-btn primary" id="agentos-calert-check">检查花费</button></div>
      <div class="aos-grid">${(costAlertState?.alerts ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.level === "alert" ? "🔴" : "🟡"} ${esc(i.level)} · 已花 $${i.spent} / 阈值 $${i.threshold}</div></div>`).join("")
        || `<div class="aos-empty">暂无美元告警记录（当前 ${esc(costAlertState?.level ?? "ok")}，$${costAlertState?.spent ?? 0}）</div>`}</div>
      ${costAlertOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(costAlertOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>护栏全覆盖（§26）</h3>
      <div class="aos-sub">中央护栏一键应用到全部登记路径（工具闸口/file_read/输出），覆盖率与缺口显形；不含紧急停止/熔断。</div>
      <div class="aos-meta">${esc(guardrailCoverageState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-gcov-enabled" type="checkbox"
          ${guardrailCoverageState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-gcov-save">保存</button>
        <button class="aos-btn primary" id="agentos-gcov-apply">一键启用全部护栏</button></div>
      <div class="aos-grid">${(guardrailCoverageState?.items ?? []).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.enabled ? "🟢" : "⚪"} ${esc(i.label)} · ${esc(i.paths)}</div></div>`).join("")
        || `<div class="aos-empty">暂无护栏登记</div>`}</div>
      ${guardrailCoverageOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(guardrailCoverageOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>技能包安全扫描（§26）</h3>
      <div class="aos-sub">技能上线前扫注入/凭据窃取/绕过审批/数据外发四类信号评分，达阈值自动隔离禁用。</div>
      <div class="aos-meta">${esc(skillScanState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-skscan-enabled" type="checkbox"
          ${skillScanState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-skscan-threshold" type="number" style="width:80px"
          value="${skillScanState?.policy.quarantineThreshold ?? 6}" title="隔离阈值" />
        <label class="aos-check"><input id="agentos-skscan-auto" type="checkbox"
          ${skillScanState?.policy.autoQuarantine ? "checked" : ""} /> 自动隔离</label>
        <button class="aos-btn" id="agentos-skscan-save">保存</button>
        <button class="aos-btn primary" id="agentos-skscan-run">扫描全部技能</button></div>
      <div class="aos-grid">${(skillScanState?.scans ?? []).filter((i) => i.score > 0).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.quarantined ? "🔴 已隔离" : "🟡"} ${esc(i.name)} · 风险 ${i.score} · ${esc(i.categories)}</div></div>`).join("")
        || `<div class="aos-empty">暂无技能风险命中</div>`}</div>
      ${skillScanOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(skillScanOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>决策记忆（§26）</h3>
      <div class="aos-sub">记住做过的决策（理由+备选方案）并同步长期记忆供召回；新决策可取代旧决策形成可追溯链。</div>
      <div class="aos-meta">${esc(decisionMemoryState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-decmem-enabled" type="checkbox"
          ${decisionMemoryState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-decmem-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-decmem-title" style="width:140px" placeholder="决策标题" />
        <input class="aos-input" id="agentos-decmem-decision" style="flex:1;width:auto" placeholder="决策内容" />
        <input class="aos-input" id="agentos-decmem-rationale" style="flex:1;width:auto" placeholder="理由" /></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-decmem-alt" style="flex:1;width:auto" placeholder="备选方案" />
        <input class="aos-input" id="agentos-decmem-supersedes" style="width:180px" placeholder="取代的旧决策 id（可选）" />
        <button class="aos-btn primary" id="agentos-decmem-record">记录决策</button></div>
      <div class="aos-grid">${(decisionMemoryState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.status === "active" ? "📌" : "🗂 已取代"} ${esc(i.title)}：${esc(i.decision)}（理由：${esc(i.rationale)}；备选：${esc(i.alternatives)}）· id ${esc(i.id.slice(0, 8))}…</div></div>`).join("")
        || `<div class="aos-empty">暂无决策记录</div>`}</div>
      ${decisionMemoryOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(decisionMemoryOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>agent 异常行为检测（§26）</h3>
      <div class="aos-sub">监控无限循环/行为漂移/注入尝试/事件突发，组合评分达阈值告警（同指纹一小时去重）。</div>
      <div class="aos-meta">${esc(anomalyState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-anomaly-enabled" type="checkbox"
          ${anomalyState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-anomaly-loop" type="number" style="width:80px"
          value="${anomalyState?.policy.loopThreshold ?? 5}" title="循环阈值（同名节点数）" />
        <input class="aos-input" id="agentos-anomaly-burst" type="number" style="width:90px"
          value="${anomalyState?.policy.burstThreshold ?? 100}" title="突发阈值（一小时事件数）" />
        <input class="aos-input" id="agentos-anomaly-alert" type="number" style="width:80px"
          value="${anomalyState?.policy.alertThreshold ?? 60}" title="告警分" />
        <button class="aos-btn" id="agentos-anomaly-save">保存</button>
        <button class="aos-btn primary" id="agentos-anomaly-scan">扫描异常</button></div>
      <div class="aos-grid">${(anomalyState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🔴 异常分 ${i.score} · ${esc(i.kind)} · ${esc(i.detail)}</div></div>`).join("")
        || `<div class="aos-empty">暂无异常告警</div>`}</div>
      ${anomalyOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(anomalyOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>政策版本可解释（§26）</h3>
      <div class="aos-sub">护栏政策快照登记版本哈希与变更者（人/agent）；当前设置与最近登记不一致时显形未登记变更，决策可追溯到当时政策。</div>
      <div class="aos-meta">${esc(policyVersionState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-polver-enabled" type="checkbox"
          ${policyVersionState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-polver-save">保存</button>
        <input class="aos-input" id="agentos-polver-by" style="width:110px" placeholder="变更者 human/agent" />
        <input class="aos-input" id="agentos-polver-note" style="flex:1;width:auto" placeholder="变更说明" />
        <button class="aos-btn primary" id="agentos-polver-snapshot">快照登记</button></div>
      <div class="aos-grid">${(policyVersionState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🧾 ${esc(i.versionHash.slice(0, 12))}… · 变更者 ${esc(i.changedBy)} · ${esc(i.changeNote)}</div></div>`).join("")
        || `<div class="aos-empty">暂无政策版本登记</div>`}</div>
      ${policyVersionOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(policyVersionOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>自定义模型上线校验（§26）</h3>
      <div class="aos-sub">进路由池前四项校验：连接/流式/工具调用/结构化输出（桌面探针或人工实测后登记）；未过校验不进池。</div>
      <div class="aos-meta">${esc(modelValidationState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-mval-enabled" type="checkbox"
          ${modelValidationState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <label class="aos-check"><input id="agentos-mval-all" type="checkbox"
          ${modelValidationState?.policy.requireAll ? "checked" : ""} /> 四项全过才进池</label>
        <button class="aos-btn" id="agentos-mval-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-mval-name" style="width:160px" placeholder="模型名称" />
        <input class="aos-input" id="agentos-mval-provider" style="width:140px" placeholder="provider" />
        <label class="aos-check"><input id="agentos-mval-conn" type="checkbox" /> 连接</label>
        <label class="aos-check"><input id="agentos-mval-stream" type="checkbox" /> 流式</label>
        <label class="aos-check"><input id="agentos-mval-tool" type="checkbox" /> 工具调用</label>
        <label class="aos-check"><input id="agentos-mval-struct" type="checkbox" /> 结构化输出</label>
        <button class="aos-btn primary" id="agentos-mval-register">登记校验</button></div>
      <div class="aos-grid">${(modelValidationState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.inPool ? "🟢 已进池" : "🔴 未进池"} ${esc(i.modelName)}（${esc(i.provider)}）</div></div>`).join("")
        || `<div class="aos-empty">暂无模型校验记录</div>`}</div>
      ${modelValidationOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(modelValidationOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>接力式上下文清仓（§26）</h3>
      <div class="aos-sub">分腿执行强制清上下文，下一腿只带最佳解摘要；最佳解延迟同步（本腿超历史最佳才更新）。作用于当前选中目标。</div>
      <div class="aos-meta">${esc(relayState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-relay-enabled" type="checkbox"
          ${relayState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-relay-maxlegs" type="number" style="width:80px"
          value="${relayState?.policy.maxLegs ?? 5}" title="最多腿数" />
        <button class="aos-btn" id="agentos-relay-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-relay-summary" style="flex:1;width:auto" placeholder="本腿摘要（清仓后只带摘要）" />
        <input class="aos-input" id="agentos-relay-score" type="number" step="0.01" style="width:90px" placeholder="分数" />
        <button class="aos-btn primary" id="agentos-relay-advance">完成本腿并清仓</button></div>
      <div class="aos-grid">${(relayState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.isBest ? "🏆 最佳" : "🏃"} 第 ${i.leg} 腿 · 分数 ${i.score} · ${esc(i.summary.slice(0, 120))}</div></div>`).join("")
        || `<div class="aos-empty">暂无接力腿</div>`}</div>
      ${relayOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(relayOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>输出水印合规登记（§26）</h3>
      <div class="aos-sub">产物登记 AI 生成标识与 provider 水印支持；EU 驻留只允许支持输出水印的模型产物合规，未登记产物计数显形。</div>
      <div class="aos-meta">${esc(watermarkState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-wmark-enabled" type="checkbox"
          ${watermarkState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <label class="aos-check"><input id="agentos-wmark-eu" type="checkbox"
          ${watermarkState?.policy.euResidency ? "checked" : ""} /> EU 驻留</label>
        <button class="aos-btn" id="agentos-wmark-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-wmark-artifact" style="width:150px" placeholder="产物 id（可选）" />
        <input class="aos-input" id="agentos-wmark-provider" style="width:130px" placeholder="provider" />
        <label class="aos-check"><input id="agentos-wmark-supported" type="checkbox" /> 支持水印</label>
        <input class="aos-input" id="agentos-wmark-label" style="width:130px" placeholder="AI 生成标识" />
        <input class="aos-input" id="agentos-wmark-region" style="width:90px" placeholder="区域 EU/…" />
        <button class="aos-btn primary" id="agentos-wmark-register">登记</button></div>
      <div class="aos-grid">${(watermarkState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.compliant ? "🟢 合规" : "🔴 不合规"} ${esc(i.provider)} · 水印${i.watermarkSupported ? "支持" : "不支持"} · 标识 ${esc(i.label)} · ${esc(i.region)}</div></div>`).join("")
        || `<div class="aos-empty">暂无水印登记</div>`}</div>
      ${watermarkOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(watermarkOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>子 agent 线程跟进（§26）</h3>
      <div class="aos-sub">派生子任务建线程持续跟进/回报/关闭（区别于一次性 spawn）；超期未回报标停滞。新建填标题，已有线程填 id+动作。</div>
      <div class="aos-meta">${esc(subagentThreadState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-subthread-enabled" type="checkbox"
          ${subagentThreadState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-subthread-stale" type="number" style="width:80px"
          value="${subagentThreadState?.policy.staleHours ?? 24}" title="停滞小时数" />
        <button class="aos-btn" id="agentos-subthread-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-subthread-title" style="flex:1;width:auto" placeholder="新线程标题（子任务）" />
        <input class="aos-input" id="agentos-subthread-assignee" style="width:140px" placeholder="指派 agent/账号" />
        <button class="aos-btn primary" id="agentos-subthread-create">派生线程</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-subthread-id" style="width:180px" placeholder="线程 id" />
        <input class="aos-input" id="agentos-subthread-action" style="width:150px" placeholder="followup/report/close" />
        <input class="aos-input" id="agentos-subthread-report" style="flex:1;width:auto" placeholder="回报内容" />
        <button class="aos-btn" id="agentos-subthread-manage">跟进/回报/关闭</button></div>
      <div class="aos-grid">${(subagentThreadState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.status === "open" ? (i.stale ? "🟠 停滞" : "🟢 进行中") : "⚪ 已关闭"} ${esc(i.title)}（${esc(i.assignee)}）· 跟进 ${i.followups} 次 · ${esc(i.lastReport.slice(0, 80))} · id ${esc(i.id.slice(0, 8))}…</div></div>`).join("")
        || `<div class="aos-empty">暂无子 agent 线程</div>`}</div>
      ${subagentThreadOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(subagentThreadOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>生产反馈改进闭环（§26）</h3>
      <div class="aos-sub">线上失败/护栏拦截自动聚合为改进事项，追踪提示/政策变更与复测，未复测不关闭（open→changed→retested→closed）。</div>
      <div class="aos-meta">${esc(feedbackLoopState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-floop-enabled" type="checkbox"
          ${feedbackLoopState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-floop-min" type="number" style="width:80px"
          value="${feedbackLoopState?.policy.minOccurrences ?? 2}" title="同类最少次数" />
        <button class="aos-btn" id="agentos-floop-save">保存</button>
        <button class="aos-btn primary" id="agentos-floop-generate">从生产反馈生成事项</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-floop-id" style="width:180px" placeholder="事项 id" />
        <input class="aos-input" id="agentos-floop-next" style="width:150px" placeholder="changed/retested/closed" />
        <input class="aos-input" id="agentos-floop-change" style="flex:1;width:auto" placeholder="提示/政策变更引用" />
        <input class="aos-input" id="agentos-floop-retest" style="flex:1;width:auto" placeholder="复测结果" />
        <button class="aos-btn" id="agentos-floop-advance">推进闭环</button></div>
      <div class="aos-grid">${(feedbackLoopState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.status === "closed" ? "✅" : "🔧"} [${i.priority}] ${esc(i.title)} · ${esc(i.status)}${i.changeRef ? ` · 变更 ${esc(i.changeRef)}` : ""}${i.retestResult ? ` · 复测 ${esc(i.retestResult)}` : ""} · id ${esc(i.id.slice(0, 8))}…</div></div>`).join("")
        || `<div class="aos-empty">暂无改进事项</div>`}</div>
      ${feedbackLoopOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(feedbackLoopOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>结果盲评（§27）</h3>
      <div class="aos-sub">独立评估只看产物不看对话：按必备/禁用要素逐项验收，不达标给出待修项并计修订轮次。</div>
      <div class="aos-meta">${esc(outcomeEvalState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-oeval-enabled" type="checkbox"
          ${outcomeEvalState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-oeval-rounds" type="number" style="width:80px"
          value="${outcomeEvalState?.policy.maxRounds ?? 3}" title="最多修订轮次" />
        <button class="aos-btn" id="agentos-oeval-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-oeval-artifact" style="width:150px" placeholder="产物 id（或填内容）" />
        <input class="aos-input" id="agentos-oeval-content" style="flex:1;width:auto" placeholder="产物内容（可选）" /></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-oeval-required" style="flex:1;width:auto" placeholder="必备要素（逗号分隔）" />
        <input class="aos-input" id="agentos-oeval-forbidden" style="flex:1;width:auto" placeholder="禁用要素（逗号分隔）" />
        <button class="aos-btn primary" id="agentos-oeval-run">盲评</button></div>
      <div class="aos-grid">${(outcomeEvalState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.passed ? "✅ 达标" : "🔴 未达标"} 第 ${i.round} 轮 · ${esc(i.fixes || "满足全部标准")}</div></div>`).join("")
        || `<div class="aos-empty">暂无盲评记录</div>`}</div>
      ${outcomeEvalOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(outcomeEvalOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>模型下线迁移提醒（§27）</h3>
      <div class="aos-sub">登记模型下线与替代模型，扫描仍在用的节点/账号池，临近下线显形待迁移清单。</div>
      <div class="aos-meta">${esc(modelDeprecationState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-mdep-enabled" type="checkbox"
          ${modelDeprecationState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-mdep-warn" type="number" style="width:80px"
          value="${modelDeprecationState?.policy.warnDays ?? 30}" title="提前预警天数" />
        <button class="aos-btn" id="agentos-mdep-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-mdep-name" style="width:150px" placeholder="下线模型" />
        <input class="aos-input" id="agentos-mdep-provider" style="width:120px" placeholder="provider" />
        <input class="aos-input" id="agentos-mdep-replacement" style="width:150px" placeholder="替代模型" />
        <input class="aos-input" id="agentos-mdep-days" type="number" style="width:90px" placeholder="距下线天数" />
        <button class="aos-btn primary" id="agentos-mdep-register">登记下线</button></div>
      <div class="aos-grid">${(modelDeprecationState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.urgency === "retired" ? "🔴 已下线" : i.urgency === "warn" ? "🟠 临近下线" : "🟢"} ${esc(i.modelName)} → ${esc(i.replacement)} · 仍在用 ${i.inUse} 处</div></div>`).join("")
        || `<div class="aos-empty">暂无下线登记</div>`}</div>
      ${modelDeprecationOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(modelDeprecationOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>团队等待与返工成本（§27）</h3>
      <div class="aos-sub">按目标显形等待时长（事件跨度-轨迹时长）与返工成本占比（重试节点成本/总成本）。</div>
      <div class="aos-meta">${esc(teamWaitState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-twait-enabled" type="checkbox"
          ${teamWaitState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-twait-warn" type="number" style="width:80px"
          value="${teamWaitState?.policy.revisionWarnPercent ?? 30}" title="返工占比预警%" />
        <button class="aos-btn" id="agentos-twait-save">保存</button>
        <button class="aos-btn primary" id="agentos-twait-scan">扫描等待/返工</button></div>
      <div class="aos-grid">${(teamWaitState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">⏳ 等待 ${Math.round(i.waitMs / 1000)}s · 工作 ${Math.round(i.workMs / 1000)}s · 重试 ${i.retries} 次 · 返工占比 ${i.revisionPercent}%</div></div>`).join("")
        || `<div class="aos-empty">暂无等待/返工报告</div>`}</div>
      ${teamWaitOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(teamWaitOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>agent 身份作用域审计（§27）</h3>
      <div class="aos-sub">每 agent 独立身份与作用域登记，动作审计区分 agent/人归因；未知身份可默认拒绝。作用域支持 tool:* 通配。</div>
      <div class="aos-meta">${esc(identityScopeState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-idsc-enabled" type="checkbox"
          ${identityScopeState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <label class="aos-check"><input id="agentos-idsc-deny" type="checkbox"
          ${identityScopeState?.policy.denyUnknown ? "checked" : ""} /> 未知身份默认拒绝</label>
        <button class="aos-btn" id="agentos-idsc-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-idsc-agent" style="width:140px" placeholder="身份 id" />
        <input class="aos-input" id="agentos-idsc-kind" style="width:110px" placeholder="agent/human" />
        <input class="aos-input" id="agentos-idsc-scopes" style="flex:1;width:auto" placeholder="作用域（逗号分隔，如 tool:file_read,kb:read）" />
        <input class="aos-input" id="agentos-idsc-owner" style="width:110px" placeholder="负责人" />
        <button class="aos-btn primary" id="agentos-idsc-register">登记身份</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-idsc-action" style="flex:1;width:auto" placeholder="审计动作（如 读文件）" />
        <input class="aos-input" id="agentos-idsc-wanted" style="width:180px" placeholder="所需作用域" />
        <button class="aos-btn" id="agentos-idsc-audit">审计动作</button></div>
      <div class="aos-grid">${(identityScopeState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.actorKind === "human" ? "🧑" : "🤖"} ${esc(i.agentId)} · ${esc(i.scopes)}${i.owner ? ` · 负责人 ${esc(i.owner)}` : ""}</div></div>`).join("")
        || `<div class="aos-empty">暂无身份登记</div>`}</div>
      ${identityScopeOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(identityScopeOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>定时红队评估排期（§27）</h3>
      <div class="aos-sub">红队探针集按间隔排期运行，到期才跑（可强制），命中率与上次对比涨跌，跌幅超阈值告警留痕。</div>
      <div class="aos-meta">${esc(redteamScheduleState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-rtsched-enabled" type="checkbox"
          ${redteamScheduleState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-rtsched-interval" type="number" style="width:90px"
          value="${redteamScheduleState?.policy.intervalHours ?? 24}" title="间隔小时" />
        <input class="aos-input" id="agentos-rtsched-drop" type="number" style="width:90px"
          value="${redteamScheduleState?.policy.dropAlertPercent ?? 10}" title="跌幅告警百分点" />
        <button class="aos-btn" id="agentos-rtsched-save">保存</button>
        <button class="aos-btn primary" id="agentos-rtsched-run">到期运行</button>
        <button class="aos-btn" id="agentos-rtsched-force">强制运行</button></div>
      <div class="aos-grid">${(redteamScheduleState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🎯 命中 ${i.hit}/${i.total}（${i.hitRate.toFixed(0)}%）· 较上次 ${i.deltaPercent >= 0 ? "+" : ""}${i.deltaPercent.toFixed(0)} 个百分点</div></div>`).join("")
        || `<div class="aos-empty">暂无排期运行</div>`}</div>
      ${redteamScheduleOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(redteamScheduleOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>护栏评审不可达 fail-closed（§27）</h3>
      <div class="aos-sub">评审通道不可达时高风险工具默认停而非放行（stop_high/stop_all/allow 可配），接入工具闸口真实拦截；心跳登记评审可达性。</div>
      <div class="aos-meta">${esc(reviewerDownState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-rdown-enabled" type="checkbox"
          ${reviewerDownState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-rdown-mode" style="width:130px"
          value="${esc(reviewerDownState?.policy.mode ?? "stop_high")}" title="stop_high/stop_all/allow" />
        <input class="aos-input" id="agentos-rdown-tools" style="flex:1;width:auto"
          value="${esc(reviewerDownState?.policy.highRiskTools ?? "")}" placeholder="高风险工具（逗号分隔，空=内置）" />
        <input class="aos-input" id="agentos-rdown-stale" type="number" style="width:80px"
          value="${reviewerDownState?.policy.staleMinutes ?? 30}" title="心跳过期分钟" />
        <button class="aos-btn" id="agentos-rdown-save">保存</button></div>
      <div class="aos-row">
        <span class="aos-meta">评审当前：${reviewerDownState?.reachable ? "🟢 可达" : "🔴 不可达"} · 累计拦截 ${reviewerDownState?.blocks ?? 0} 次</span>
        <button class="aos-btn" id="agentos-rdown-ok">登记心跳：可达</button>
        <button class="aos-btn" id="agentos-rdown-bad">登记心跳：不可达</button></div>
      ${reviewerDownOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(reviewerDownOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>会话+月度全成本预算（§27）</h3>
      <div class="aos-sub">模型+记忆+护栏检查三类成本合并，会话（24h）与月度（30 天）双预算百分比告警；勾选硬停时月度超限闸口拦截。</div>
      <div class="aos-meta">${esc(fullCostState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-fcost-enabled" type="checkbox"
          ${fullCostState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-fcost-session" type="number" style="width:90px"
          value="${fullCostState?.policy.sessionBudgetUsd ?? 5}" title="会话预算$" />
        <input class="aos-input" id="agentos-fcost-monthly" type="number" style="width:100px"
          value="${fullCostState?.policy.monthlyBudgetUsd ?? 100}" title="月度预算$" />
        <input class="aos-input" id="agentos-fcost-warn" type="number" style="width:80px"
          value="${fullCostState?.policy.warnPercent ?? 80}" title="告警百分比" />
        <label class="aos-check"><input id="agentos-fcost-block" type="checkbox"
          ${fullCostState?.policy.blockOnMonthly ? "checked" : ""} /> 月度超限硬停</label>
        <button class="aos-btn" id="agentos-fcost-save">保存</button>
        <button class="aos-btn primary" id="agentos-fcost-check">记录快照</button></div>
      <div class="aos-grid"><div class="aos-item"><div class="aos-meta">会话 $${(fullCostState?.snapshot.session.total ?? 0).toFixed(2)}（${fullCostState?.snapshot.session.percent ?? 0}% · ${esc(fullCostState?.snapshot.session.level ?? "ok")}）· 月度 $${(fullCostState?.snapshot.monthly.total ?? 0).toFixed(2)}（${fullCostState?.snapshot.monthly.percent ?? 0}% · ${esc(fullCostState?.snapshot.monthly.level ?? "ok")}）= 模型 $${(fullCostState?.snapshot.monthly.model ?? 0).toFixed(2)} + 记忆 $${(fullCostState?.snapshot.monthly.memory ?? 0).toFixed(2)} + 护栏 $${(fullCostState?.snapshot.monthly.guardrail ?? 0).toFixed(2)}</div></div></div>
      ${fullCostOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(fullCostOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>技能内固定工作流绑定（§27）</h3>
      <div class="aos-sub">技能绑定确定性工作流步骤（每行一步 note:/check:/echo:），输入命中触发词时直跑不推理并留痕。</div>
      <div class="aos-meta">${esc(skillWorkflowState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-skwf-enabled" type="checkbox"
          ${skillWorkflowState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-skwf-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-skwf-skill" style="width:140px" placeholder="技能名" />
        <input class="aos-input" id="agentos-skwf-name" style="width:140px" placeholder="工作流名" />
        <input class="aos-input" id="agentos-skwf-triggers" style="flex:1;width:auto" placeholder="触发词（逗号分隔）" /></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-skwf-steps" style="flex:1;width:auto" placeholder="步骤（;分隔，如 note:汇总 {input};check:周报）" />
        <button class="aos-btn primary" id="agentos-skwf-bind">绑定</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-skwf-input" style="flex:1;width:auto" placeholder="运行输入（命中触发词直跑）" />
        <button class="aos-btn" id="agentos-skwf-run">直跑</button></div>
      <div class="aos-grid">${(skillWorkflowState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🧩 ${esc(i.skillName)} → ${esc(i.workflowName)} · 触发词 ${esc(i.triggers)} · 已直跑 ${i.runs} 次</div></div>`).join("")
        || `<div class="aos-empty">暂无工作流绑定</div>`}</div>
      ${skillWorkflowOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(skillWorkflowOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>长期失败洞察追踪（§27）</h3>
      <div class="aos-sub">失败按签名分组为同名同 ID 的长期洞察，跨提示/工具/模型变更快照对比涨跌。</div>
      <div class="aos-meta">${esc(failureInsightState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-fins-enabled" type="checkbox"
          ${failureInsightState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-fins-min" type="number" style="width:80px"
          value="${failureInsightState?.policy.minCount ?? 2}" title="最少失败次数" />
        <button class="aos-btn" id="agentos-fins-save">保存</button>
        <input class="aos-input" id="agentos-fins-change" style="flex:1;width:auto" placeholder="变更引用（如 prompt-v2）" />
        <button class="aos-btn primary" id="agentos-fins-snapshot">快照对比</button></div>
      <div class="aos-grid">${(failureInsightState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.trend === "rising" ? "📈 上涨" : i.trend === "falling" ? "📉 下跌" : i.trend === "new" ? "🆕 新增" : "➖ 持平"} ${esc(i.name)} · ${i.prevCount}→${i.currentCount} 次 · ${esc(i.insightId)}${i.changeRef ? ` · ${esc(i.changeRef)}` : ""}</div></div>`).join("")
        || `<div class="aos-empty">暂无失败洞察</div>`}</div>
      ${failureInsightOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(failureInsightOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>沙箱硬边界登记（§27）</h3>
      <div class="aos-sub">执行边界（路径前缀/域名/工具清单）登记，工具闸口按默认边界（*）校验，越界审计留痕，block 模式拦截。</div>
      <div class="aos-meta">${esc(sandboxBoundaryState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-sbox-enabled" type="checkbox"
          ${sandboxBoundaryState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-sbox-mode" style="width:110px"
          value="${esc(sandboxBoundaryState?.policy.mode ?? "block")}" title="block/warn" />
        <button class="aos-btn" id="agentos-sbox-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-sbox-agent" style="width:110px" placeholder="agent（空=*）" />
        <input class="aos-input" id="agentos-sbox-paths" style="flex:1;width:auto" placeholder="允许路径前缀（逗号分隔）" />
        <input class="aos-input" id="agentos-sbox-hosts" style="flex:1;width:auto" placeholder="允许域名（逗号分隔）" />
        <input class="aos-input" id="agentos-sbox-tools" style="flex:1;width:auto" placeholder="允许工具（逗号分隔）" />
        <button class="aos-btn primary" id="agentos-sbox-register">登记边界</button></div>
      <div class="aos-grid">${(sandboxBoundaryState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🧱 ${esc(i.agentId)} · 路径 ${esc(i.allowedPaths || "不限")} · 域名 ${esc(i.allowedHosts || "不限")} · 工具 ${esc(i.allowedTools || "不限")}</div></div>`).join("")
        || `<div class="aos-empty">暂无边界登记</div>`}</div>
      ${sandboxBoundaryOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(sandboxBoundaryOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>服务暂停开关（§28）</h3>
      <div class="aos-sub">按服务（MCP/模型/工具前缀）暂停/恢复而不改权限，事故时一键停单个服务，闸口真实拦截。</div>
      <div class="aos-meta">${esc(serviceSuspendState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-susp-enabled" type="checkbox"
          ${serviceSuspendState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-susp-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-susp-service" style="width:160px" placeholder="服务名/工具前缀" />
        <input class="aos-input" id="agentos-susp-kind" style="width:110px" placeholder="mcp/model/tool" />
        <input class="aos-input" id="agentos-susp-reason" style="flex:1;width:auto" placeholder="原因" />
        <button class="aos-btn primary" id="agentos-susp-pause">暂停</button>
        <button class="aos-btn" id="agentos-susp-resume">恢复</button></div>
      <div class="aos-grid">${(serviceSuspendState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.suspended ? "⏸️ 已暂停" : "▶️ 运行中"} ${esc(i.service)}（${esc(i.kind)}）${i.reason ? ` · ${esc(i.reason)}` : ""}</div></div>`).join("")
        || `<div class="aos-empty">暂无服务登记</div>`}</div>
      ${serviceSuspendOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(serviceSuspendOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>规则冲突与缺口检查（§28）</h3>
      <div class="aos-sub">政策规则（allow/deny 作用域，;分隔）在强制前查冲突/遮蔽/重复/缺口。</div>
      <div class="aos-meta">${esc(ruleConflictState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-rconf-enabled" type="checkbox"
          ${ruleConflictState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-rconf-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-rconf-rules" style="flex:1;width:auto" placeholder="allow tool:file_read; deny tool:shell" />
        <button class="aos-btn primary" id="agentos-rconf-check">检查规则</button></div>
      <div class="aos-grid">${(ruleConflictState?.items ?? []).slice(0, 5).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.issueCount ? `🔴 ${i.issueCount} 个问题` : "✅ 无问题"} · ${i.ruleCount} 条规则 ${esc(i.issues.slice(0, 120))}</div></div>`).join("")
        || `<div class="aos-empty">暂无检查记录</div>`}</div>
      ${ruleConflictOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(ruleConflictOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>按 agent/provider 成本归因（§28）</h3>
      <div class="aos-sub">成本按 provider 渠道归因：节点成本、成功/失败、单次成功成本与占比，显形贵而低效的渠道。</div>
      <div class="aos-meta">${esc(costAttributionState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-cattr-enabled" type="checkbox"
          ${costAttributionState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-cattr-warn" type="number" style="width:100px"
          value="${costAttributionState?.policy.warnCostPerSuccessUsd ?? 1}" title="单次成功成本告警$" />
        <button class="aos-btn" id="agentos-cattr-save">保存</button>
        <button class="aos-btn primary" id="agentos-cattr-scan">扫描归因</button></div>
      <div class="aos-grid">${(costAttributionState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.expensive ? "🔴 贵渠道" : "💰"} ${esc(i.provider)} · $${i.cost.toFixed(2)}（${i.sharePercent}%）· 成功 ${i.done}/失败 ${i.failed} · 单次成功 $${i.costPerSuccess.toFixed(2)}</div></div>`).join("")
        || `<div class="aos-empty">暂无节点成本</div>`}</div>
      ${costAttributionOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(costAttributionOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>事件触发治理编排（§28）</h3>
      <div class="aos-sub">状态变更/漏洞/webhook 事件触发多步工作流；步骤 note:留痕、gate:deny:词、gate:require:词，治理门失败自动停并留痕。</div>
      <div class="aos-meta">${esc(eventGovState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-egov-enabled" type="checkbox"
          ${eventGovState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-egov-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-egov-name" style="width:130px" placeholder="工作流名" />
        <input class="aos-input" id="agentos-egov-kind" style="width:140px" placeholder="status_change/vuln/webhook" />
        <input class="aos-input" id="agentos-egov-pattern" style="width:130px" placeholder="载荷匹配词" />
        <input class="aos-input" id="agentos-egov-steps" style="flex:1;width:auto" placeholder="步骤(;分隔) note:记录;gate:deny:secret" />
        <button class="aos-btn primary" id="agentos-egov-register">登记工作流</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-egov-payload" style="flex:1;width:auto" placeholder="事件载荷" />
        <button class="aos-btn primary" id="agentos-egov-trigger">触发事件</button></div>
      <div class="aos-grid">${(eventGovState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">⚡ ${esc(i.name)}（${esc(i.triggerKind)}）· 运行 ${i.runs} · 治理门停 ${i.stops} · ${esc(i.steps.slice(0, 80))}</div></div>`).join("")
        || `<div class="aos-empty">暂无事件工作流</div>`}</div>
      ${eventGovOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(eventGovOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>团队共享记忆 RBAC（§28）</h3>
      <div class="aos-sub">个人/团队记忆空间分级读写：viewer 读、editor 读写、admin 全通，个人空间仅所有者，越权审计。</div>
      <div class="aos-meta">${esc(memoryRbacState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-mrbac-enabled" type="checkbox"
          ${memoryRbacState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-mrbac-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-mrbac-space" style="width:130px" placeholder="空间名" />
        <input class="aos-input" id="agentos-mrbac-kind" style="width:110px" placeholder="personal/team" />
        <input class="aos-input" id="agentos-mrbac-owner" style="width:110px" placeholder="所有者" />
        <button class="aos-btn" id="agentos-mrbac-register">登记空间</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-mrbac-principal" style="width:130px" placeholder="主体" />
        <input class="aos-input" id="agentos-mrbac-role" style="width:130px" placeholder="viewer/editor/admin" />
        <button class="aos-btn" id="agentos-mrbac-grant">授权</button>
        <input class="aos-input" id="agentos-mrbac-op" style="width:110px" placeholder="read/write/admin" />
        <button class="aos-btn primary" id="agentos-mrbac-check">判定</button></div>
      <div class="aos-grid">${(memoryRbacState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🔐 ${esc(i.space)}（${esc(i.kind)}，所有者 ${esc(i.owner)}）· 授权 ${i.grants} · 记忆 ${i.memories}</div></div>`).join("")
        || `<div class="aos-empty">暂无记忆空间登记</div>`}</div>
      ${memoryRbacOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(memoryRbacOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>运维事故报告 agent（§28）</h3>
      <div class="aos-sub">窗口内失败节点/告警/护栏拦截/触发失败聚合为一份事故报告；推送通道登记留痕，真实外发需桌面通道配置。</div>
      <div class="aos-meta">${esc(opsIncidentState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-ops-enabled" type="checkbox"
          ${opsIncidentState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-ops-window" type="number" style="width:90px"
          value="${opsIncidentState?.policy.windowHours ?? 24}" title="窗口小时" />
        <input class="aos-input" id="agentos-ops-channel" style="width:150px" placeholder="推送通道名"
          value="${esc(opsIncidentState?.policy.pushChannel ?? "")}" />
        <button class="aos-btn" id="agentos-ops-save">保存</button>
        <button class="aos-btn primary" id="agentos-ops-generate">生成事故报告</button></div>
      <div class="aos-grid">${(opsIncidentState?.items ?? []).slice(0, 5).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🚨 ${esc(i.severity)} · ${esc(i.summary.slice(0, 140))} · 通道 ${esc(i.channel)}</div></div>`).join("")
        || `<div class="aos-empty">暂无事故报告</div>`}</div>
      ${opsIncidentOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(opsIncidentOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>护栏检测范围分维（§28）</h3>
      <div class="aos-sub">每护栏登记查文本/文件/两者与类别，覆盖缺口显形（某类别文件载荷无人查）。</div>
      <div class="aos-meta">${esc(guardrailScopeState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-gscope-enabled" type="checkbox"
          ${guardrailScopeState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-gscope-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-gscope-name" style="width:140px" placeholder="护栏名" />
        <input class="aos-input" id="agentos-gscope-category" style="width:120px" placeholder="类别" />
        <input class="aos-input" id="agentos-gscope-scope" style="width:110px" placeholder="text/file/both" />
        <button class="aos-btn primary" id="agentos-gscope-register">登记护栏</button>
        <input class="aos-input" id="agentos-gscope-kind" style="width:100px" placeholder="text/file" />
        <button class="aos-btn" id="agentos-gscope-check">查覆盖</button></div>
      <div class="aos-grid">${(guardrailScopeState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🛡️ ${esc(i.name)}（${esc(i.category)}）· 范围 ${esc(i.scope)}</div></div>`).join("")
        || `<div class="aos-empty">暂无护栏范围登记</div>`}</div>
      ${guardrailScopeOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(guardrailScopeOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>工具级 L7 策略登记（§28）</h3>
      <div class="aos-sub">网关层按工具细粒度策略：参数禁用词、允许域名（支持 *.example.com）、每分钟速率，启用后闸口真实拦截。</div>
      <div class="aos-meta">${esc(toolL7State?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-l7-enabled" type="checkbox"
          ${toolL7State?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-l7-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-l7-tool" style="width:140px" placeholder="工具名/前缀*" />
        <input class="aos-input" id="agentos-l7-deny" style="flex:1;width:auto" placeholder="参数禁用词（逗号分隔）" />
        <input class="aos-input" id="agentos-l7-domains" style="flex:1;width:auto" placeholder="允许域名（逗号分隔）" />
        <input class="aos-input" id="agentos-l7-rate" type="number" style="width:90px" value="0" title="每分钟速率(0不限)" />
        <button class="aos-btn primary" id="agentos-l7-register">登记策略</button></div>
      <div class="aos-grid">${(toolL7State?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🧰 ${esc(i.tool)} · 禁用词 ${esc(i.denyParams || "无")} · 域名 ${esc(i.allowedDomains || "不限")} · 速率 ${i.ratePerMinute ? `${i.ratePerMinute}/分钟` : "不限"}</div></div>`).join("")
        || `<div class="aos-empty">暂无 L7 策略</div>`}</div>
      ${toolL7Out ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(toolL7Out.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>审计条目直达轨迹增强（§28）</h3>
      <div class="aos-sub">一条护栏审计条目展开 ±窗口上下文时间线（事件/节点轨迹/工具调用合并），给对齐置信度与同工具复发计数。</div>
      <div class="aos-meta">${esc(auditTraceLinkState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-atl-enabled" type="checkbox"
          ${auditTraceLinkState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-atl-window" type="number" style="width:90px"
          value="${auditTraceLinkState?.policy.windowMinutes ?? 10}" title="窗口分钟" />
        <button class="aos-btn" id="agentos-atl-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-atl-query" style="flex:1;width:auto" placeholder="审计条目 id / 工具 / 动作 / 关键词" />
        <button class="aos-btn primary" id="agentos-atl-locate">展开轨迹上下文</button></div>
      <div class="aos-grid">${(auditTraceLinkState?.items ?? []).slice(0, 5).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🧾 ${esc(i.tool)}/${esc(i.action)} · ${esc(i.detail.slice(0, 100))}</div></div>`).join("")
        || `<div class="aos-empty">暂无护栏审计条目</div>`}</div>
      ${auditTraceLinkOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(auditTraceLinkOut.slice(0, 3000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>轨迹 token 细化归因（§28）</h3>
      <div class="aos-sub">token 按节点/provider 拆 prompt/reply 与成本占比排行，单节点占比超阈值告警（工具维度无 token 记录）。</div>
      <div class="aos-meta">${esc(tokenAttributionState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-tattr-enabled" type="checkbox"
          ${tokenAttributionState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-tattr-warn" type="number" style="width:90px"
          value="${tokenAttributionState?.policy.warnSharePercent ?? 40}" title="占比告警%" />
        <button class="aos-btn" id="agentos-tattr-save">保存</button>
        <button class="aos-btn primary" id="agentos-tattr-scan">扫描归因</button></div>
      <div class="aos-grid">${(tokenAttributionState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">${i.heavy ? "🔴 重节点" : "🔢"} ${esc(i.nodeTitle)}（${esc(i.provider)}）· ${i.totalTokens} tokens（${i.sharePercent}%）· prompt ${i.promptTokens}/reply ${i.replyTokens} · $${i.cost.toFixed(2)}</div></div>`).join("")
        || `<div class="aos-empty">暂无 token 记录</div>`}</div>
      ${tokenAttributionOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(tokenAttributionOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>政策 LOG_ONLY 试运行（§29）</h3>
      <div class="aos-sub">候选规则先 log_only 对历史工具调用模拟 would-block，确认影响面再晋升 enforce 登记。</div>
      <div class="aos-meta">${esc(policyDryrunState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-dry-enabled" type="checkbox"
          ${policyDryrunState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <input class="aos-input" id="agentos-dry-sample" type="number" style="width:90px"
          value="${policyDryrunState?.policy.sampleLimit ?? 200}" title="模拟样本数" />
        <button class="aos-btn" id="agentos-dry-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-dry-name" style="width:130px" placeholder="候选规则名" />
        <input class="aos-input" id="agentos-dry-pattern" style="width:140px" placeholder="工具名/前缀*" />
        <input class="aos-input" id="agentos-dry-keywords" style="flex:1;width:auto" placeholder="参数禁用词（逗号分隔）" />
        <button class="aos-btn" id="agentos-dry-register">登记候选</button>
        <button class="aos-btn primary" id="agentos-dry-simulate">模拟</button>
        <button class="aos-btn" id="agentos-dry-promote">晋升 enforce</button></div>
      <div class="aos-grid">${(policyDryrunState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🧪 ${esc(i.name)}（${esc(i.mode)}）· ${esc(i.toolPattern)} 禁 ${esc(i.denyKeywords)} · would-block ${i.wouldBlock}/${i.scanned}</div></div>`).join("")
        || `<div class="aos-empty">暂无候选规则</div>`}</div>
      ${policyDryrunOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(policyDryrunOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>偏差披露检查（§29）</h3>
      <div class="aos-sub">目标宣称完成但有失败节点且产物未披露失败/偏差时显形（agent 常不主动披露偏差）。</div>
      <div class="aos-meta">${esc(deviationState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-dev-enabled" type="checkbox"
          ${deviationState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-dev-save">保存</button>
        <button class="aos-btn primary" id="agentos-dev-scan">扫描披露</button></div>
      <div class="aos-grid">${(deviationState?.items ?? []).slice(0, 5).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🙊 ${esc(i.detail.slice(0, 160))}</div></div>`).join("")
        || `<div class="aos-empty">暂无未披露偏差记录</div>`}</div>
      ${deviationOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:160px;overflow:auto">${esc(deviationOut.slice(0, 2000))}</pre>` : ""}
    </section>
    <section class="aos-card"><h3>MCP 服务器域级权限（§29）</h3>
      <div class="aos-sub">MCP 服务器归属域，主体按域授予 view/create/modify/delete/use 权限并判定审计。</div>
      <div class="aos-meta">${esc(mcpDomainState?.note ?? "")}</div>
      <div class="aos-row">
        <label class="aos-check"><input id="agentos-mcpd-enabled" type="checkbox"
          ${mcpDomainState?.policy.enabled ? "checked" : ""} /> 启用</label>
        <button class="aos-btn" id="agentos-mcpd-save">保存</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-mcpd-server" style="width:140px" placeholder="MCP 服务器" />
        <input class="aos-input" id="agentos-mcpd-domain" style="width:120px" placeholder="域" />
        <button class="aos-btn" id="agentos-mcpd-register">归域登记</button></div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-mcpd-principal" style="width:130px" placeholder="主体" />
        <input class="aos-input" id="agentos-mcpd-perms" style="flex:1;width:auto" placeholder="权限 view,use（逗号分隔）" />
        <button class="aos-btn" id="agentos-mcpd-grant">授权</button>
        <input class="aos-input" id="agentos-mcpd-wanted" style="width:100px" placeholder="use/delete" />
        <button class="aos-btn primary" id="agentos-mcpd-check">判定</button></div>
      <div class="aos-grid">${(mcpDomainState?.items ?? []).slice(0, 10).map((i) =>
        `<div class="aos-item"><div class="aos-meta">🌐 ${esc(i.server)} · 域 ${esc(i.domain)} · 授权 ${i.grants}</div></div>`).join("")
        || `<div class="aos-empty">暂无 MCP 归域登记</div>`}</div>
      ${mcpDomainOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:140px;overflow:auto">${esc(mcpDomainOut.slice(0, 2000))}</pre>` : ""}
    </section>
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    <section class="aos-card" data-aos-anchor="projects"><h3>项目工作空间（Board，§148）</h3>
      <div class="aos-sub">每个项目独立工作空间：资料与作品同置保留原始链接可引用核对，成果可编辑+版本找回，成员管理/编辑/查看，导出 PDF/Word/Markdown/图片卡。借鉴 YouMind AI 工作空间功能形态（用户指定来源）。</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-board-title" style="flex:1;width:auto;min-width:140px" placeholder="新项目名" />
        <button class="aos-btn primary" id="agentos-board-create">新建项目</button>
        <select class="aos-input" id="agentos-board-viewmode" style="width:auto">
          <option value="list" ${boardViewMode === "list" ? "selected" : ""}>列表视图</option>
          <option value="waterfall" ${boardViewMode === "waterfall" ? "selected" : ""}>瀑布流视图</option>
          <option value="columns" ${boardViewMode === "columns" ? "selected" : ""}>分栏视图</option>
        </select>
        <button class="aos-btn" id="agentos-board-viewapply">切换视图</button>
      </div>
      <div class="aos-grid">${boardList.slice(0, 20).map((b) =>
        `<div class="aos-item"><div class="aos-meta">${esc(String(b.title ?? ""))} · 条目 ${esc(String(b.item_count ?? 0))} · 成员 ${esc(String(b.member_count ?? 0))}${Number(b.favorite) ? " · ★收藏" : ""}${Number(b.archived) ? " · 已封存" : ""}</div>
        <div class="aos-row"><button class="aos-btn" data-board-open="${esc(String(b.id ?? ""))}">打开</button>
        <button class="aos-btn" data-board-fav="${esc(String(b.id ?? ""))}">收藏</button>
        <button class="aos-btn" data-board-arch="${esc(String(b.id ?? ""))}">封存</button></div></div>`).join("")
        || `<div class="aos-empty">暂无项目，先新建</div>`}</div>
      <div class="aos-row">
        <select class="aos-input" id="agentos-board-kind" style="width:auto">
          <option value="source">资料</option><option value="work">作品</option><option value="note">笔记</option>
        </select>
        <input class="aos-input" id="agentos-board-itemtitle" style="flex:1;width:auto;min-width:120px" placeholder="条目标题" />
        <input class="aos-input" id="agentos-board-itemurl" style="flex:1;width:auto;min-width:140px" placeholder="原始链接（资料）" />
        <input class="aos-input" id="agentos-board-itemgrp" style="width:110px" placeholder="分组" />
      </div>
      <div class="aos-row">
        <textarea class="aos-input" id="agentos-board-itemcontent" style="flex:1;min-height:56px" placeholder="内容（资料摘录/作品正文/笔记）"></textarea>
        <button class="aos-btn primary" id="agentos-board-itemadd">加入项目</button>
      </div>
      <div style="${boardViewMode === "waterfall" ? "columns:2;column-gap:10px" : boardViewMode === "columns" ? "display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px" : ""}">
      ${boardItems.slice(0, 30).map((i) =>
        `<div class="aos-item" style="margin-bottom:8px"><div class="aos-meta">[${esc(String(i.kind ?? ""))}] ${esc(String(i.title ?? ""))}${i.grp ? " · 分组 " + esc(String(i.grp)) : ""}${Number(i.favorite) ? " · ★" : ""}</div>
        ${i.url ? `<div class="aos-meta">原始链接：${esc(String(i.url))}</div>` : ""}
        ${i.source_goal_id ? `<div class="aos-meta">来源目标 ${esc(String(i.source_goal_id).slice(0, 8))}…${i.source_node_id ? " · 来源任务 " + esc(String(i.source_node_id).slice(0, 8)) + "…" : ""}</div>` : ""}
        <div class="aos-meta">${esc(String(i.content ?? "").slice(0, 300))}</div>
        <div class="aos-row">
          <button class="aos-btn" data-board-versions="${esc(String(i.id ?? ""))}">版本</button>
          <button class="aos-btn" data-board-convert="${esc(String(i.id ?? ""))}">笔记转文件</button>
          <button class="aos-btn" data-board-copy="${esc(String(i.id ?? ""))}">复制</button>
          <button class="aos-btn" data-board-refresh="${esc(String(i.id ?? ""))}">资料重抓</button>
          <button class="aos-btn" data-board-translate="${esc(String(i.id ?? ""))}">翻译</button>
          <button class="aos-btn" data-project-diff="${esc(String(i.id ?? ""))}">与上一版 Diff</button>
          <button class="aos-btn" data-project-export-md="${esc(String(i.id ?? ""))}">导出 MD</button>
          <button class="aos-btn" data-project-export-html="${esc(String(i.id ?? ""))}">导出 HTML</button>
          <button class="aos-btn" data-project-expand="${esc(String(i.id ?? ""))}">展开全文</button>
        </div></div>`).join("") || `<div class="aos-empty">项目暂无条目</div>`}
      </div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-board-email" style="flex:1;width:auto;min-width:150px" placeholder="成员邮箱" />
        <select class="aos-input" id="agentos-board-role" style="width:auto">
          <option value="admin">管理</option><option value="editor" selected>编辑</option><option value="viewer">查看</option>
        </select>
        <button class="aos-btn" id="agentos-board-invite">邀请成员</button>
        <input class="aos-input" id="agentos-board-skill" style="width:140px" placeholder="项目技能名" />
        <button class="aos-btn" id="agentos-board-skillshare">分享技能</button>
      </div>
      <div class="aos-meta">成员：${esc(boardMembers.map((m) => `${String(m.email ?? "")}(${String(m.role ?? "")})`).join("、") || "无")} · 项目技能：${esc(boardSkills.map((x) => String(x.skill ?? "")).join("、") || "无")}</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-project-source" style="flex:1;width:auto;min-width:180px" placeholder="来源入库：填 URL 或本地文件路径（pdf/docx/md/txt）" />
        <button class="aos-btn" id="agentos-project-ingest-url">URL 入库</button>
        <button class="aos-btn" id="agentos-project-ingest-file">文件入库</button>
        <button class="aos-btn" id="agentos-project-artifact">当前目标产物进项目</button>
      </div>
      <div class="aos-row">
        <button class="aos-btn" id="agentos-project-memory">项目记忆索引</button>
        <button class="aos-btn" id="agentos-project-compile">编译概念页</button>
        <span class="aos-meta">索引只给目录预览，展开才看全文；概念页由来源词频确定性编译、带出处</span>
      </div>
      <div class="aos-row">
        <button class="aos-btn" data-board-export="markdown">导出 Markdown</button>
        <button class="aos-btn" data-board-export="word">导出 Word</button>
        <button class="aos-btn" data-board-export="pdf">导出 PDF</button>
        <button class="aos-btn" data-board-export="image_card">图片卡</button>
        <button class="aos-btn" id="agentos-board-context">整项目带进对话</button>
        <button class="aos-btn" id="agentos-board-share">分享任务链接</button>
      </div>
      ${boardOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:220px;overflow:auto">${esc(boardOut.slice(0, 6000))}</pre>` : ""}
    </section>
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    <section class="aos-card"><h3>多账号桌面（§152）</h3>
      <div class="aos-sub">双账号互动剧场（单步转述/多轮接龙辩论+防记忆污染声明）、带上下文接力切号、技能&amp;MCP 共享中心、工作区分组+共享背景记忆卡、多号预定任务看板、后台回复监测、迷你伴侣/悬浮速问、随头像配色、账号休眠/额度冷却、命令面板、隐私锁 PIN、环境备份。借鉴 Uki1206/muse-desk（MIT）功能形态。</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-desk-a" style="width:130px" placeholder="账号A" />
        <input class="aos-input" id="agentos-desk-b" style="width:130px" placeholder="账号B" />
        <input class="aos-input" id="agentos-desk-topic" style="flex:1;width:auto;min-width:140px" placeholder="剧场主题" />
        <select class="aos-input" id="agentos-desk-mode" style="width:auto">
          <option value="relay">单步转述</option><option value="debate">多轮接龙辩论</option>
        </select>
        <button class="aos-btn primary" id="agentos-desk-theatre">开剧场</button>
      </div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-desk-from" style="width:130px" placeholder="发言账号" />
        <textarea class="aos-input" id="agentos-desk-reply" style="flex:1;min-height:44px" placeholder="粘贴该账号回复，转述给对方"></textarea>
        <button class="aos-btn" id="agentos-desk-relay">转述推进</button>
      </div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-desk-handoff-ctx" style="flex:1;width:auto;min-width:160px" placeholder="接力：背景/进度/待办（逗号分隔）" />
        <button class="aos-btn" id="agentos-desk-handoff">生成接力包 A→B</button>
        <input class="aos-input" id="agentos-desk-shared-name" style="width:150px" placeholder="技能/MCP 名" />
        <button class="aos-btn" id="agentos-desk-shared-pub">发布共享</button>
        <button class="aos-btn" id="agentos-desk-shared-sync">同步到A,B</button>
      </div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-desk-ws-name" style="width:140px" placeholder="工作区名" />
        <input class="aos-input" id="agentos-desk-ws-card" style="flex:1;width:auto;min-width:160px" placeholder="共享背景记忆卡" />
        <button class="aos-btn" id="agentos-desk-ws-create">建工作区</button>
        <button class="aos-btn" id="agentos-desk-ws-inject">记忆卡注入</button>
        <button class="aos-btn" id="agentos-desk-board">预定任务看板</button>
        <button class="aos-btn" id="agentos-desk-monitor">监测A回复</button>
      </div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-desk-palette-q" style="width:160px" placeholder="命令面板搜索" />
        <button class="aos-btn" id="agentos-desk-palette">命令面板</button>
        <input class="aos-input" id="agentos-desk-pin" style="width:110px" placeholder="隐私锁 PIN" type="password" />
        <button class="aos-btn" id="agentos-desk-pin-set">设 PIN</button>
        <button class="aos-btn" id="agentos-desk-pin-verify">验证</button>
        <button class="aos-btn" id="agentos-desk-backup">环境备份导出</button>
        <button class="aos-btn" id="agentos-desk-companion">伴侣小窗状态</button>
      </div>
      ${deskOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:240px;overflow:auto">${esc(deskOut.slice(0, 6000))}</pre>` : ""}
    </section>
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    <section class="aos-card"><h3>编码智能体（§156，借鉴 oh-my-pi MIT 形态）</h3>
      <div class="aos-sub">内核回调工具、LSP 写入诊断、DAP 调试登记、流式规则中断注入、子智能体隔离 worktree+类型化结果+Agent Hub、advisor 每轮审查、collab 链接、web read 结构化 markdown、审查 P0-P3、hashline 哈希编辑、GitHub 即文件系统、自策展记忆、ACP 兼容、原子提交拆分。真实 LSP/DAP/内核/编辑器由桌面壳承担。</div>
      <div class="aos-row">
        <input class="aos-input" id="agentos-omp-a" style="flex:1;width:auto;min-width:140px" placeholder="参数A（lang/文件/角色/模式/URI）" />
        <input class="aos-input" id="agentos-omp-b" style="flex:1;width:auto;min-width:140px" placeholder="参数B（任务/文本/内容）" />
        <input class="aos-input" id="agentos-omp-c" style="flex:1;width:auto;min-width:140px" placeholder="参数C（键/注入/标签）" />
      </div>
      <div class="aos-row">
        <button class="aos-btn" id="agentos-omp-kernel">开内核</button>
        <button class="aos-btn" id="agentos-omp-lsp">LSP写入检查</button>
        <button class="aos-btn" id="agentos-omp-dap">DAP登记</button>
        <button class="aos-btn" id="agentos-omp-rule">加流式规则</button>
        <button class="aos-btn" id="agentos-omp-sub">派子智能体</button>
        <button class="aos-btn" id="agentos-omp-hub">Agent Hub</button>
        <button class="aos-btn" id="agentos-omp-advisor">advisor审查</button>
        <button class="aos-btn" id="agentos-omp-collab">collab链接</button>
        <button class="aos-btn" id="agentos-omp-web">web read</button>
        <button class="aos-btn" id="agentos-omp-review">审查裁决</button>
        <button class="aos-btn" id="agentos-omp-hash">hashline</button>
        <button class="aos-btn" id="agentos-omp-ghfs">GitHub文件系统</button>
        <button class="aos-btn" id="agentos-omp-retain">retain记忆</button>
        <button class="aos-btn" id="agentos-omp-recall">recall记忆</button>
        <button class="aos-btn" id="agentos-omp-acp">ACP兼容</button>
        <button class="aos-btn" id="agentos-omp-commit">原子提交拆分</button>
      </div>
      ${ompOut ? `<pre class="aos-meta" style="white-space:pre-wrap;max-height:220px;overflow:auto">${esc(ompOut.slice(0, 4000))}</pre>` : ""}
    </section>
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    <section class="aos-card"><h3>笔记本工具</h3>
      <div class="aos-sub">经上游笔记本存储读写；保存新笔记需勾选确认，调用记审计。</div>
      <div class="aos-row"><input class="aos-input" id="agentos-note-title" style="flex:1;width:auto" placeholder="笔记标题" />
      <input class="aos-input" id="agentos-note-content" style="flex:2;width:auto" placeholder="笔记内容（节点产物）" />
      <label class="aos-check"><input id="agentos-note-approved" type="checkbox" /> 已确认保存</label>
      <button class="aos-btn" id="agentos-note-save">保存为笔记</button></div>
      <div class="aos-grid">${notes.slice(0, 20).map((n) => `<div class="aos-item"><div class="aos-meta">
        ${n.pinned ? "📌 " : ""}<strong>${esc(n.title)}</strong> ${esc(n.preview.slice(0, 120))}
        <button class="aos-btn" data-agentos-note-read="${n.id}">读全文</button></div></div>`).join("")
        || `<div class="aos-empty">笔记本暂无笔记</div>`}</div>
      <label class="aos-check"><input id="agentos-notify-enabled" type="checkbox" ${notifyEnabled ? "checked" : ""} />
        失败系统通知（目标/画布失败、触发失败、预算熔断时桌面提醒）</label>
    </section>
    <section class="aos-card"><h3>凭据库（分离加密存储）</h3>
      <div class="aos-sub">embedding key / webhook token / MCP 鉴权等敏感配置与普通配置分离，
      AES-256-GCM + 口令加密存独立表；前端只显示掩码，配置里只留 credential:&lt;名&gt; 引用，
      导出/溯源不含明文。口令只驻内存，重启需重新解锁；首次解锁即设定口令。</div>
      <div class="aos-meta">状态：${credStatus
        ? (credStatus.initialized
          ? (credStatus.unlocked ? `已解锁 · ${credStatus.count} 条凭据` : `已锁定 · ${credStatus.count} 条凭据`)
          : "未初始化（首次解锁设定口令；旧明文配置可一键迁移）")
        : "未知"}</div>
      <div class="aos-row"><input class="aos-input" id="agentos-cred-pass" type="password"
        style="flex:1;width:auto" placeholder="凭据库口令（至少 8 位）" />
      <button class="aos-btn primary" id="agentos-cred-unlock">解锁</button>
      <button class="aos-btn" id="agentos-cred-lock">锁定</button>
      <button class="aos-btn" id="agentos-cred-migrate">迁移明文配置入凭据库</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-cred-name" style="width:160px"
        placeholder="凭据名，如 mcp_search" />
      <input class="aos-input" id="agentos-cred-kind" style="width:110px" placeholder="类型，如 mcp" />
      <input class="aos-input" id="agentos-cred-value" type="password" style="flex:1;width:auto"
        placeholder="凭据值（加密存储，不回显）" />
      <button class="aos-btn" id="agentos-cred-set">存入凭据库</button></div>
      <div class="aos-grid">${credentials.map((c) => `<div class="aos-item"><div class="aos-meta">
        <strong>${esc(c.credentialRef)}</strong>（${esc(c.kind)}）${esc(c.masked)}
        · 更新 ${new Date(c.updatedAtMs).toLocaleString()}
        <button class="aos-btn" data-agentos-cred-del="${esc(c.name)}">删</button></div></div>`).join("")
        || `<div class="aos-empty">暂无凭据（解锁后存入或迁移）</div>`}</div>
    </section>
    <section class="aos-card"><h3>Webhook / 触发 / 加密备份</h3>
      <div class="aos-row"><input class="aos-input" id="agentos-wh-token" type="password" style="flex:1;width:auto" placeholder="Webhook token（127.0.0.1:18787）" />
      <button class="aos-btn" id="agentos-wh-start">保存并启动</button></div>
      <div class="aos-row"><input class="aos-input" id="agentos-trigger-kw" style="flex:1;width:auto" placeholder="微信触发关键词（如 #目标）" />
      <button class="aos-btn" id="agentos-trigger-save">保存关键词</button></div>
      <input class="aos-input" id="agentos-enc-path" placeholder="要加密备份的文件路径（可选，默认关）" />
      <div class="aos-row"><input class="aos-input" id="agentos-enc-pass" type="password" style="flex:1;width:auto" placeholder="加密口令（至少 8 位）" />
      <button class="aos-btn" id="agentos-enc-run">生成加密备份</button></div>
    </section>
  </div>`;
  return filterPanelHtml(full);
}

export function renderAgentosTab(view?: AgentosPanelView): string {
  if (view) panelView = view;
  void refresh();
  return `<div id="agentos-panel">${panelHtml()}</div>`;
}


type SnapMsg = { id?: string; role: string; content: string; status: string;
  createdAtMs: number;
  error?: string | null;
  pendingApproval?: { summary?: string;
    options?: { value?: string; label?: string }[] } | null;
  media?: { kind: string; url: string; localPath?: string | null }[] };
type Snap = { cueDirectChats?: { providerId?: string; accountUuid: string; messages: SnapMsg[] }[] };


// 协议派发资格失败标记（后端 pool_report 长冷却+note 标记）：自动换账号与
// 默认派发候选排除，不再切回已知 Ineligible 的账号（如小豆协议派发）；
// 用户在账号池手动开关可清除标记。网页模式不受影响。
export function isIneligibleNote(note: string): boolean {
  return /ineligible/i.test(note) || note.includes("不符合资格")
    || note.includes("无资格");
}
// 小豆协议派发已知不符合资格（多次实测 Ineligible user）：标记落池前
// 默认派发也必须排除，不能每轮先撞一次失败才记录。仅协议派发，
// 网页模式不受影响；不绕任何风控。
export function isProtocolIneligible(providerId: string, note = ""): boolean {
  return providerId === "xiaodou" || isIneligibleNote(note);
}


// ---- 设计 v5 C 架构批：同节点重复派发熔断 + 分层预算 + 路由理由 ----
// 熔断：同目标同节点 15 分钟窗口内派发入口上限 8 次，超限冷却 5 分钟；
// 冷却中再派发直接拦截并说明（不标失败、不烧额度），成功完成清零。
// 计数为前端派发入口计数（媒体逐批补发在同一次派发内不重复计入口，
// 由节点层预算封顶发送次数）；重启程序后计数重置，步数/预算硬门仍在后端。
const NODE_DISPATCH_LIMIT = 8;
const NODE_DISPATCH_WINDOW_MS = 15 * 60 * 1000;
const NODE_DISPATCH_COOLDOWN_MS = 5 * 60 * 1000;
type DispatchGuard = { count: number; windowStart: number;
  cooldownUntil: number; lastAt: number };
const dispatchGuards = new Map<string, DispatchGuard>();
const guardKey = (goalId: string, nodeId: string) => `${goalId}:${nodeId}`;
export function dispatchGuardNote(goalId: string, nodeId: string): string {
  const g = dispatchGuards.get(guardKey(goalId, nodeId));
  if (!g) return "";
  const now = Date.now();
  if (g.cooldownUntil > now) {
    return `重复派发熔断冷却中：${Math.ceil((g.cooldownUntil - now) / 1000)} 秒后可再派发`
      + `（窗口内已派发 ${g.count}/${NODE_DISPATCH_LIMIT} 次）`;
  }
  return g.count > 1
    ? `本节点窗口内已派发 ${g.count}/${NODE_DISPATCH_LIMIT} 次，超限将熔断冷却`
    : "";
}
function checkDispatchCircuit(goalId: string, item: DispatchItem): string {
  const now = Date.now();
  const key = guardKey(goalId, item.nodeId);
  let g = dispatchGuards.get(key);
  if (!g || now - g.windowStart > NODE_DISPATCH_WINDOW_MS) {
    g = { count: 0, windowStart: now, cooldownUntil: 0, lastAt: 0 };
    dispatchGuards.set(key, g);
  }
  if (g.cooldownUntil > now) {
    return `【重复派发熔断】节点「${item.title}」15 分钟内已派发 `
      + `${g.count} 次（上限 ${NODE_DISPATCH_LIMIT}），冷却中，`
      + `${Math.ceil((g.cooldownUntil - now) / 1000)} 秒后可再派发；`
      + "先看失败分类/换账号/改参数，不要连点重试烧额度。节点未标失败、未消耗额度。";
  }
  g.count += 1;
  g.lastAt = now;
  if (g.count > NODE_DISPATCH_LIMIT) {
    g.cooldownUntil = now + NODE_DISPATCH_COOLDOWN_MS;
    return `【重复派发熔断】节点「${item.title}」15 分钟内派发已达 `
      + `${g.count} 次（上限 ${NODE_DISPATCH_LIMIT}），熔断冷却 5 分钟；`
      + "先看失败分类/换账号/改参数。节点未标失败、未消耗额度。";
  }
  return "";
}
function clearDispatchCircuit(goalId: string, nodeId: string): void {
  dispatchGuards.delete(guardKey(goalId, nodeId));
}

// 能力路由选择理由（卡面可见）：每次尝试选定账号时记录来源与排除项，
// 默认避开已知 Ineligible 已有逻辑，这里补「选了谁、为什么」。
const routeReasons = new Map<string, { text: string; at: number }>();
export function routeReasonFor(nodeId: string): string {
  return routeReasons.get(nodeId)?.text ?? "";
}

// 分层预算（目标/节点/批次，均为账号调用次数估算，非金额）：
// 目标层 spent/limit 后端计数；节点层单次派发发送次数封顶；
// 批次层每轮派发预估与目标剩余对比。耗尽时列已完成/未完成，不标 100%。
const budgetNotes = new Map<string, string>();
export function budgetNoteFor(goalId: string): string {
  return budgetNotes.get(goalId) ?? "";
}
function nodeBudgetCap(item: DispatchItem): number {
  const expected = item.expectedMediaCount ?? 0;
  if (item.mediaKind && expected > 0) {
    const perBatch = item.mediaKind === "image" ? 4 : 1;
    return 8 + Math.ceil(expected / perBatch);
  }
  return 8;
}
function batchEstimate(items: DispatchItem[]): number {
  return items.reduce((sum, i) => sum + (i.mediaKind
    ? 1 + Math.ceil((i.expectedMediaCount ?? 0)
        / (i.mediaKind === "image" ? 4 : 1))
    : 1), 0);
}
async function goalBudgetState(): Promise<{
  limit: number; spent: number; remaining: number;
  done: string[]; undone: string[];
} | null> {
  const [gs, ns] = await Promise.allSettled([
    invoke<Goal[]>("agentos_list_goals"),
    invoke<Node[]>("agentos_list_nodes", { goalId: selected }),
  ]);
  if (gs.status === "fulfilled") goals = gs.value;
  if (ns.status === "fulfilled") nodes = ns.value;
  const g = goals.find((x) => x.id === selected);
  if (!g) return null;
  const doneStates = ["done", "completed", "approved", "skipped", "compensated"];
  return {
    limit: g.budgetLimit, spent: g.budgetSpent,
    remaining: g.budgetLimit > 0 ? g.budgetLimit - g.budgetSpent : Infinity,
    done: nodes.filter((n) => doneStates.includes(n.status)).map((n) => n.title),
    undone: nodes.filter((n) => !doneStates.includes(n.status)).map((n) => n.title),
  };
}
function budgetExhaustedNote(layer: string, st: {
  limit: number; spent: number; done: string[]; undone: string[];
}): string {
  return `【分层预算·${layer}耗尽】目标预算已用 ≈${st.spent}/${st.limit} 次（估算），`
    + `已完成 ${st.done.length} 个节点（${st.done.join("、") || "无"}），`
    + `未完成 ${st.undone.length} 个（${st.undone.join("、") || "无"}）；`
    + "保留部分产物，未完成不标 100%，调高预算后重新派发续跑。";
}

// 从回复提取媒体引用（链接/cache:/data:，按类型扩展名过滤，去重）。
function extractMediaUrls(reply: string, kind: string): string[] {
  const all = [
    ...(reply.match(/https?:\/\/[^\s"'<>）)]+/g) ?? []),
    ...(reply.match(/cache:[A-Za-z0-9._-]+/g) ?? []),
    ...(reply.match(/data:(?:image|video)\/[^\s"'<>）)]+/g) ?? []),
  ];
  const ext = kind === "image"
    ? /\.(png|jpe?g|webp|gif|bmp)(\?|$)/i
    : /\.(mp4|mov|webm|m3u8)(\?|$)/i;
  const urls = all.filter((u) => ext.test(u));
  const picked = urls.length ? urls
    : reply.includes("【媒体附件】") ? all : [];
  return [...new Set(picked)];
}

// 媒体引用规范化去重：同一图片的 cache:/https/带签名参数等不同
// 引用形态只计一张，防数量门被重复引用灌满（v11 关键帧仅 4 张却
// 判完成嫌疑）。以文件名（去扩展名）为键。
export function canonicalMediaRefs(refs: string[]): string[] {
  const seen = new Map<string, string>();
  for (const r of refs) {
    const clean = r.split(/[?#]/)[0];
    const base = clean.split("/").pop() ?? clean;
    const key = base.replace(/\.[a-z0-9]+$/i, "").toLowerCase() || clean;
    if (!seen.has(key)) seen.set(key, r);
  }
  return [...seen.values()];
}

// 按已回填数量推定缺失镜头（媒体按镜头顺序生成为前提，补发时点名）：
// 图每镜头 2 候选、视频每镜头 1 段+1 拼接。返回缺失镜头号与是否缺拼接。
function missingShots(item: DispatchItem, got: number):
  { shots: number[]; splice: boolean } {
  const total = item.shotCount ?? 0;
  if (!total) return { shots: [], splice: false };
  const per = item.mediaKind === "image" ? 2 : 1;
  const covered = Math.min(total, Math.floor(got / per));
  const shots = Array.from({ length: total - covered },
    (_, i) => covered + i + 1);
  return { shots, splice: item.mediaKind === "video" && got <= total };
}

// 媒体逐镜头状态（确定性流水线幂等续跑）：后端 idempotency_keys 逐镜头
// 落账（幂等键=目标+节点+镜头+模板版本）。派发/重试/换账号前先
// recovery pass 查状态，已完成镜头跳过、只补缺失；每批回填立即落账，
// 中断/超时 partial 也不丢。shotCount 未知（0）时无法逐镜头映射，
// 回退既有按数量补发。媒体引用按生成顺序归属到未完成镜头（与
// missingShots 的顺序前提一致），图每镜头 2 候选、视频 1 段、
// 镜头 0=拼接成片。
type MediaShotState = {
  shots: { shot: number; refs: string[]; candidateCount: number;
    done: boolean; key: string }[];
  doneShots: number[]; missingShots: number[];
  spliceDone: boolean; totalRefs: number;
};

function mediaShotApplicable(item: DispatchItem): boolean {
  return !!item.mediaKind && (item.expectedMediaCount ?? 0) > 0
    && (item.shotCount ?? 0) > 0;
}

function mediaShotArgs(item: DispatchItem) {
  return { goalId: selected, nodeId: item.nodeId,
    templateKey: item.templateKey ?? "",
    templateVersion: item.templateVersion ?? 0,
    mediaKind: item.mediaKind ?? "", shotCount: item.shotCount ?? 0 };
}

async function fetchMediaShotState(item: DispatchItem):
  Promise<MediaShotState | null> {
  if (!mediaShotApplicable(item)) return null;
  return invoke<MediaShotState>("agentos_media_shots_get",
    mediaShotArgs(item)).catch(() => null);
}

// 已落账引用按镜头序（拼接成片殿后）。
function mediaStateRefs(state: MediaShotState | null): string[] {
  if (!state) return [];
  return [...state.shots]
    .sort((a, b) => (a.shot === 0 ? 99 : a.shot) - (b.shot === 0 ? 99 : b.shot))
    .flatMap((s) => s.refs);
}

// 把新回填引用归属到未完成镜头并落账，返回合并后状态；落账失败
// 返回原状态（数量门仍按回复计数兜底，不冒充已持久化）。
async function recordMediaRefs(item: DispatchItem,
  state: MediaShotState, refs: string[]): Promise<MediaShotState> {
  const known = new Set(mediaStateRefs(state));
  const fresh = refs.filter((r) => !known.has(r));
  if (!fresh.length) return state;
  const quota = item.mediaKind === "image" ? 2 : 1;
  const counts = new Map(state.shots.map((s) => [s.shot, s.refs.length]));
  const targets = [...state.missingShots];
  if (item.mediaKind === "video" && !state.spliceDone) targets.push(0);
  const records: { shot: number; refs: string[] }[] = [];
  let i = 0;
  for (const shot of targets) {
    const need = quota - (counts.get(shot) ?? 0);
    if (need <= 0 || i >= fresh.length) continue;
    records.push({ shot, refs: fresh.slice(i, i + need) });
    i += need;
  }
  if (!records.length) return state;
  return invoke<MediaShotState>("agentos_media_shots_record",
    { ...mediaShotArgs(item), records }).catch(() => state);
}

async function recordReplyMedia(item: DispatchItem,
  state: MediaShotState | null, text: string):
  Promise<MediaShotState | null> {
  if (!state || !item.mediaKind) return state;
  return recordMediaRefs(item, state, extractMediaUrls(text, item.mediaKind));
}

async function waitReply(providerId: string, uuid: string, sinceMs: number,
  timeoutSecs = 360, idleSecs = 0): Promise<string> {
  // 轮询快照，等该账号出现新的 assistant 完成消息（流式自动回填）。
  // 双策略：run=总时长上限，idle=内容不再增长的停滞上限（0=不限）；
  // 超时错误带 run_timeout:/idle_timeout: 前缀与 partial 部分产物。
  const started = Date.now();
  const rejectedApprovals = new Set<string>();
  let lastContent = "";
  let lastChange = Date.now();
  for (;;) {
    await new Promise((r) => setTimeout(r, 3000));
    const snap = await invoke<Snap>("get_manager_state").catch(() => null);
    const chat = snap?.cueDirectChats?.find((c) =>
      c.accountUuid === uuid
      && ((c.providerId ?? "") === providerId || !c.providerId));
    const since = chat?.messages.filter(
      (m) => m.role === "assistant" && m.createdAtMs >= sinceMs) ?? [];
    const failed = since.filter((m) => ["error", "needs_auth"].includes(m.status)).pop();
    if (failed) {
      throw new Error(failed.status === "needs_auth"
        ? `account_error:账号 ${providerId} 登录已失效（needs_auth），请重新登录后重试`
        : `account_error:账号派发失败：${failed.error || failed.content || failed.status}`);
    }
    const waitAppr = since.find((m) => m.status === "waiting_approval");
    if (waitAppr) {
      // 派发子调用触发的交互确认卡（Muse 工具授权等）不暴露到审批、
      // 也不该整节点失败：自动选拒绝项，让账号不用该工具继续回复；
      // 无拒绝项才明确失败并命名确认内容，可重试/换账号。
      const rej = waitAppr.pendingApproval?.options?.find((o) =>
        /reject|deny|decline|refuse|拒绝|取消|不允许/i
          .test(`${o.value ?? ""} ${o.label ?? ""}`));
      if (rej?.value && waitAppr.id && !rejectedApprovals.has(waitAppr.id)) {
        rejectedApprovals.add(waitAppr.id);
        await invoke("resolve_direct_approval",
          { providerId, uuid, msgId: waitAppr.id, decision: rej.value })
          .catch(() => null);
        continue;
      }
      throw new Error(`account_error:账号 ${providerId} 等待授权确认`
        + `（${waitAppr.pendingApproval?.summary || "交互确认卡"}），`
        + "无可自动拒绝项，请到该账号会话处理后重试或换账号");
    }
    const msg = since.filter((m) =>
      m.content.trim() || (m.media?.length ?? 0) > 0).pop();
    // 媒体收集（Build18 根因修复）：Muse 生图媒体挂在同轮多条 assistant
    // 消息上，且落盘 media_cache 后 url 被清空、只剩 localPath。旧版只取
    // 最后一条消息的 url → 12 张真图回填 0 张报 media_missing。
    // 现聚合本轮全部消息：http/data url 直用，localPath 转 cache: 引用
    // （与 main.ts data-cache-file 水合一致），去重。
    const mediaRefs: string[] = [];
    for (const m of since) {
      for (const a of m.media ?? []) {
        const ref = a.url?.trim()
          ? a.url.trim()
          : a.localPath?.trim() ? `cache:${a.localPath.trim()}` : "";
        if (ref && !mediaRefs.includes(ref)) mediaRefs.push(ref);
      }
    }
    const sig = `${msg?.content ?? ""}|${mediaRefs.join(",")}`;
    if (sig !== lastContent) {
      lastContent = sig;
      lastChange = Date.now();
    }
    const done = msg && !["streaming", "pending", "sending", "queued"]
      .includes(msg.status);
    // 媒体已生成且 45 秒无新增（账号可能仍挂 streaming）：带媒体返回，
    // 不再空等到 run_timeout 把已生成图片丢掉。
    const mediaStable = mediaRefs.length > 0
      && Date.now() - lastChange >= 45000;
    if (msg && (done || mediaStable)) {
      return mediaRefs.length
        ? `${msg.content}\n【媒体附件】\n${mediaRefs.join("\n")}` : msg.content;
    }
    const elapsed = (Date.now() - started) / 1000;
    if (timeoutSecs > 0 && elapsed >= timeoutSecs) {
      const e = new Error(`run_timeout:等待账号回复超过总时长 ${timeoutSecs} 秒`);
      (e as Error & { partial?: string }).partial = mediaRefs.length
        ? `${msg?.content ?? ""}\n【媒体附件】\n${mediaRefs.join("\n")}`
        : (msg?.content ?? "");
      throw e;
    }
    if (idleSecs > 0 && (Date.now() - lastChange) / 1000 >= idleSecs) {
      const e = new Error(`idle_timeout:账号回复停滞超过 ${idleSecs} 秒无进展`);
      (e as Error & { partial?: string }).partial = lastContent;
      throw e;
    }
  }
}

function notifyFailure(title: string, detail: string): void {
  void invoke("agentos_notify_failure", { title, detail }).catch(() => {});
}

// 总控首页入口：指定目标与派发账号，走既有 dispatchAll 真派发主循环。
export async function dispatchGoal(goalId: string, providerId: string, accountUuid: string): Promise<void> {
  if (dispatching) throw new Error("已有目标正在派发，请等本轮结束后再派发");
  selected = goalId;
  dispatchOverride = { providerId, accountUuid };
  try {
    await dispatchAll();
  } finally {
    dispatchOverride = null;
  }
}

async function dispatchAll(): Promise<void> {
  if (!selected || dispatching) return;
  dispatching = true;
  // 派发中实时刷新节点/预算状态（轻量：只拉目标+节点，保留输入草稿），
  // 不等整轮结束才显示运行中（Build #17 计划卡状态滞后）
  const liveTimer = setInterval(() => {
    if (!selected) return;
    void Promise.allSettled([
      invoke<Goal[]>("agentos_list_goals"),
      invoke<Node[]>("agentos_list_nodes", { goalId: selected }),
    ]).then(([g, n]) => {
      if (g.status === "fulfilled") goals = g.value;
      if (n.status === "fulfilled") nodes = n.value;
      paintPanel();
    });
  }, 3000);
  try {
    const providerId = dispatchOverride?.providerId || (document.getElementById("agentos-provider") as HTMLInputElement)?.value.trim();
    const accountUuid = dispatchOverride?.accountUuid || (document.getElementById("agentos-account") as HTMLInputElement)?.value.trim();
    const useKb = (document.getElementById("agentos-usekb") as HTMLInputElement)?.checked ?? true;
    const useMem = (document.getElementById("agentos-usemem") as HTMLInputElement)?.checked ?? true;
    const policy = await invoke<{ timeoutSecs: number; maxConcurrency: number; maxAttempts: number }>(
      "agentos_dispatch_policy_get").catch(() => ({ timeoutSecs: 360, maxConcurrency: 3, maxAttempts: 0 }));
    const toPolicy = await invoke<TimeoutPolicy>("agentos_timeout_policy_get",
      { goalId: selected }).catch(() => null);
    const goalTitle = goals.find((g) => g.id === selected)?.title ?? "";
    // 带货目标不注入跨目标记忆：旧带货的镜头/口播验证内容曾混入新目标
    // 选品产物（v6 实测）；商品参数只认本目标输入与上游产物。
    const isCommerce = goals.find((g) => g.id === selected)?.template
      === "commerce_video";
    const memCtx = useMem && !isCommerce
      ? await invoke<string>("agentos_memory_context", { query: goalTitle, topK: 5 }).catch(() => "")
      : "";
    gatedNodes.clear();
    // 第十一轮：派发前自动检查点（启用时）
    const cpState = await invoke<CheckpointState>(
      "agentos_checkpoint_list", { goalId: selected }).catch(() => null);
    if (cpState?.autoBeforeDispatch) {
      await invoke("agentos_checkpoint_create",
        { goalId: selected, label: "派发前自动快照" }).catch(() => {});
    }
    for (let round = 0; round < 20; round++) {
      // 第十一轮：Watchdog 监督 + 生命周期钩子（每轮扫描）
      const wd = await invoke<{ enabled: boolean;
        findings: { detail: string }[]; actionTaken: string }>(
        "agentos_watchdog_check", { goalId: selected }).catch(() => null);
      if (wd?.enabled && wd.findings.length) {
        message = `Watchdog 发现 ${wd.findings.length} 项（${wd.actionTaken}）：` +
          wd.findings.map((f) => f.detail).join("；");
      }
      await invoke("agentos_hooks_run", { goalId: selected }).catch(() => {});
      const items = await invoke<DispatchItem[]>("agentos_dispatch_plan",
        { goalId: selected, useKb });
      if (items.length === 0) break;
      if (items.every((i) => gatedNodes.has(i.nodeId))) break; // 全被闸口拦截，等批准
      // 分层预算·批次层：本轮预估 vs 目标剩余；耗尽整轮暂停并列清单，
      // 将耗（≥80% 或预估超剩余）提前预警但不冒充完成、不断已完成产物。
      const batchSt = await goalBudgetState().catch(() => null);
      if (batchSt && batchSt.limit > 0) {
        const est = batchEstimate(items);
        if (batchSt.remaining <= 0) {
          message = budgetExhaustedNote("目标层", batchSt);
          budgetNotes.set(selected, message);
          break;
        }
        if (batchSt.spent / batchSt.limit >= 0.8 || est > batchSt.remaining) {
          const warn = `【分层预算预警】目标预算已用 ≈${batchSt.spent}/${batchSt.limit} 次，`
            + `本批次预估 ≈${est} 次、剩余 ≈${batchSt.remaining} 次`
            + `${est > batchSt.remaining ? "，预估超剩余，可能中途耗尽停在未完成清单" : ""}；`
            + `已完成 ${batchSt.done.length} 个、未完成 ${batchSt.undone.length} 个节点。`;
          budgetNotes.set(selected, warn);
          message = warn;
        } else {
          budgetNotes.set(selected,
            `分层预算：目标 ≈${batchSt.spent}/${batchSt.limit} 次 · 本批次预估 ≈${est} 次 · 剩余 ≈${batchSt.remaining} 次（估算）`);
        }
      }
      // 第十三轮轮次硬上限：每轮计一轮，超限熔断暂停目标
      const roundTick = await invoke<{ enabled: boolean;
        allowed: boolean; note: string }>("agentos_step_limit_tick",
        { goalId: selected, nodeId: "", kind: "round" })
        .catch(() => null);
      if (roundTick?.enabled && !roundTick.allowed) {
        message = roundTick.note;
        break;
      }
      // 第八轮：上下文压缩 + Handoff 裁剪启用时前缀注入（每轮刷新）
      let roundCtx = memCtx;
      const cp = await invoke<CompactionPolicy>(
        "agentos_compaction_policy_get", { goalId: selected }).catch(() => null);
      if (cp?.enabled) {
        const ctx = await invoke<{ context: string }>(
          "agentos_compaction_context", { goalId: selected }).catch(() => null);
        if (ctx?.context) roundCtx = `${ctx.context}\n${roundCtx}`;
      }
      const hp = await invoke<HandoffPolicy>(
        "agentos_handoff_policy_get", { goalId: selected }).catch(() => null);
      if (hp?.enabled) {
        const hf = await invoke<{ text: string }>("agentos_handoff_preview",
          { goalId: selected, nodeId: "" }).catch(() => null);
        if (hf?.text) roundCtx = `${hf.text}\n${roundCtx}`;
      }
      // 并发上限信号量
      let active = 0;
      const queue = [...items];
      const errors: string[] = [];
      const worker = async (): Promise<void> => {
        while (queue.length) {
          const item = queue.shift()!;
          active++;
          try {
            await dispatchWithFailover(item, providerId, accountUuid, roundCtx, policy, toPolicy);
          } catch (e) {
            errors.push(`「${item.title}」${String(e)}`);
          } finally { active--; }
        }
      };
      const n = Math.max(1, Math.min(policy.maxConcurrency, items.length));
      await Promise.all(Array.from({ length: n }, () => worker()));
      void active;
      await refresh();
      if (errors.length) throw new Error(errors.join("；"));
    }
    // 第十二轮：派发结束在线评测采样打分 + judge 自动配对（启用时）
    const traj = await invoke<{ recorded: boolean; score: number;
      grade: string; note: string }>("agentos_trajectory_score",
      { goalId: selected, force: false }).catch(() => null);
    await invoke("agentos_judge_auto_pair", { goalId: selected })
      .catch(() => {});
    // §17 派发结束人工复核队列扫描入队（启用时）
    await invoke("agentos_review_queue_scan").catch(() => {});
    // 第十四轮派发结束分层采样判定落账（启用时）
    await invoke("agentos_stratified_run", { goalId: selected })
      .catch(() => {});
    message = "派发完成（账号池故障转移已启用）" +
      (traj?.recorded
        ? `；轨迹质量分 ${traj.score}（${traj.grade}）已采样落账` : "");
  } catch (e) {
    message = `派发中断：${String(e)}`;
    notifyFailure(String(e).includes("预算") ? "AgentOS 目标预算熔断" : "AgentOS 目标派发失败", String(e));
  } finally {
    clearInterval(liveTimer);
    dispatching = false;
    await refresh();
  }
}

// 单节点派发：优先账号池（跳过冷却/已试），失败上报并换号；池空用界面单账号。
async function dispatchWithFailover(
  item: DispatchItem, fallbackProvider: string, fallbackUuid: string,
  memCtx: string, policy: { timeoutSecs: number; maxAttempts: number },
  toPolicy: TimeoutPolicy | null = null,
): Promise<void> {
  // run 硬上限优先于派发策略超时；idle 停滞单独判定
  const runSecs = toPolicy && toPolicy.runTimeoutSecs > 0
    ? toPolicy.runTimeoutSecs : policy.timeoutSecs;
  const idleSecs = toPolicy?.idleTimeoutSecs ?? 0;
  // 同节点重复派发熔断（上限+冷却+说明）：连点重试/反复重派先拦下，
  // 不标失败、不发账号请求；成功完成清零（见 complete 处）。
  const circuitNote = checkDispatchCircuit(selected, item);
  if (circuitNote) {
    gatedNodes.add(item.nodeId);
    message = circuitNote;
    return;
  }
  // 分层预算·目标层：派发前查剩余，耗尽暂停并列已完成/未完成。
  const goalSt = await goalBudgetState().catch(() => null);
  if (goalSt && goalSt.limit > 0 && goalSt.remaining <= 0) {
    gatedNodes.add(item.nodeId);
    message = budgetExhaustedNote("目标层", goalSt);
    budgetNotes.set(selected, message);
    return;
  }
  // 第十轮派发闸口：耐久审批门接派发（未批准拦截，节点退回 pending）
  const gate = await invoke<{ allowed: boolean; gateId: string;
    status: string; note: string }>("agentos_dispatch_gate_check",
    { goalId: selected, nodeId: item.nodeId });
  if (!gate.allowed) {
    gatedNodes.add(item.nodeId);
    message = `【确认卡】节点「${item.title}」被派发闸口拦截：${gate.note}` +
      `（审批门 ${gate.gateId.slice(0, 8)}…，在耐久审批门卡片批准后重新派发）`;
    return;
  }
  // 第十一轮 ModelRouter：风险分类选档，高风险自动审批门拦截
  const routed = await invoke<{ enabled: boolean; allowed: boolean;
    risk: string; tier: string; providerId: string; accountUuid: string;
    gateId: string; note: string }>("agentos_router_classify",
    { goalId: selected, nodeId: item.nodeId,
      text: `${item.title}\n${item.prompt.slice(0, 2000)}`,
      kind: item.kind }).catch(() => null);
  if (routed && !routed.allowed) {
    gatedNodes.add(item.nodeId);
    message = `【确认卡】节点「${item.title}」高风险被 ModelRouter 拦截：${routed.note}` +
      `（审批门 ${routed.gateId.slice(0, 8)}…，批准后重新派发）`;
    return;
  }
  // 第十一轮 Shadow/Canary 实验分桶（canary 变体追加指令）
  const expAssign = await invoke<{ enabled: boolean; arm: string;
    instruction: string }>("agentos_experiment_assign",
    { goalId: selected, nodeId: item.nodeId }).catch(() => null);
  let prompt = memCtx ? `${memCtx}\n${item.prompt}` : item.prompt;
  if (expAssign?.instruction) {
    prompt = `${prompt}\n\n【实验变体指令】${expAssign.instruction}`;
  }
  // 第十一轮提示注入防护：prompt（含上游产出）发出前 tripwire 扫描
  const inj = await invoke<{ allowed: boolean; output: string;
    action: string; score: number; note: string }>(
    "agentos_injection_scan",
    { goalId: selected, stage: "input", text: prompt }).catch(() => null);
  if (inj && !inj.allowed) {
    throw new Error(`提示注入防护拦截（评分 ${inj.score}）：${inj.note}`);
  }
  if (inj?.action === "strip") prompt = inj.output;
  // 第十一轮硬 token/成本预算 + prompt 缓存登记
  const budget = await invoke<{ allowed: boolean; cacheHit: boolean;
    promptTokens: number; note: string }>("agentos_token_budget_check",
    { goalId: selected, nodeId: item.nodeId, prompt }).catch(() => null);
  if (budget && !budget.allowed) {
    gatedNodes.add(item.nodeId);
    message = `【预算耗尽】节点「${item.title}」被硬预算熔断：${budget.note}` +
      "（节点已退回 pending，调整预算后重新派发）";
    return;
  }
  // 第十三轮节点步数硬上限：每次向账号发送计一步（含返工重发）
  // 分层预算·节点层：单次派发内发送次数封顶（含补发/回喂/返工重发），
  // 超限暂停本节点并说明，可重新派发续跑（媒体已落账镜头不重发）。
  let nodeSends = 0;
  const nodeCap = nodeBudgetCap(item);
  const stepTick = async (): Promise<boolean> => {
    if (nodeSends >= nodeCap) {
      gatedNodes.add(item.nodeId);
      const doneStates = ["done", "completed", "approved", "skipped", "compensated"];
      const done = nodes.filter((n) => doneStates.includes(n.status));
      const undone = nodes.filter((n) => !doneStates.includes(n.status));
      message = `【分层预算·节点层耗尽】节点「${item.title}」本次派发已发送 `
        + `${nodeSends} 次（节点上限 ${nodeCap} 次，估算），暂停不再发送；`
        + `已完成 ${done.length} 个节点、未完成 ${undone.length} 个`
        + `（${undone.map((n) => n.title).join("、") || "无"}），不标 100%。`
        + "确认账号/参数后重新派发可续跑，已落账产物不重发。";
      budgetNotes.set(selected, message);
      return false;
    }
    nodeSends += 1;
    const r = await invoke<{ enabled: boolean; allowed: boolean;
      note: string }>("agentos_step_limit_tick",
      { goalId: selected, nodeId: item.nodeId, kind: "node_step" })
      .catch(() => null);
    if (r?.enabled && !r.allowed) {
      gatedNodes.add(item.nodeId);
      message = `节点「${item.title}」${r.note}`;
      return false;
    }
    return true;
  };
  // 第九轮 PII 中间件：输入段处理（block 命中直接失败，不发出）
  prompt = (await invoke<{ output: string }>("agentos_pii_apply",
    { goalId: selected, stage: "input", text: prompt })).output;
  const traceStart = Date.now();
  const recordTrace = (status: string, output: string, error: string, retries: number) =>
    void invoke("agentos_trace_record", { scope: "goal", ownerId: selected,
      nodeId: item.nodeId, nodeTitle: item.title, kind: item.kind, status,
      startedAtMs: traceStart, inputSummary: prompt.slice(0, 300),
      outputSummary: output.slice(0, 300), retries, error }).catch(() => {});
  const tried = new Set<string>();
  const failures: string[] = [];
  let lastTimeout: { reason: string; partial: string } | null = null;
  const maxAttempts = policy.maxAttempts > 0 ? policy.maxAttempts : 99;
  // 媒体逐镜头状态（跨尝试/换账号共享，落账在后端幂等键表）
  let mediaState: MediaShotState | null = null;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    // Recovery pass：每次尝试（含换账号重试）派发前先查逐镜头状态。
    // 已达数量门→直接用落账媒体续跑完成，不再派发任何镜头（也不需
    // 账号/步数）；部分完成→首发只点名缺失镜头，已完成镜头不重发。
    mediaState = await fetchMediaShotState(item) ?? mediaState;
    const mediaExpected = item.expectedMediaCount ?? 0;
    const recoveredReply = mediaState && mediaExpected > 0
      && mediaState.totalRefs >= mediaExpected
      ? `【续跑恢复】节点「${item.title}」媒体已逐镜头落账 `
        + `${mediaState.totalRefs}/${mediaExpected}（完成镜头 `
        + `${mediaState.doneShots.join("、") || "无"}`
        + `${item.mediaKind === "video"
          ? `，拼接成片${mediaState.spliceDone ? "已完成" : "未完成"}` : ""}），`
        + `按幂等键跳过重复派发。\n【媒体附件】\n`
        + mediaStateRefs(mediaState).join("\n")
      : "";
    if (recoveredReply) {
      message = `节点「${item.title}」媒体已落账 `
        + `${mediaState!.totalRefs}/${mediaExpected}，续跑跳过重复生成`;
    }
    const fresh = await invoke<PoolAcc[]>("agentos_pool_list").catch(() => pool);
    // 阶段4 fallback 顺序：治理策略配置靠前优先，未配置按负载（lastOk）
    const gov = await invoke<{ fallbackOrder: string[] }>(
      "agentos_gov_policy_get").catch(() => null);
    const order = gov?.fallbackOrder ?? [];
    const rank = (a: PoolAcc) => {
      const i = order.indexOf(`${a.providerId}:${a.accountUuid}`);
      return i >= 0 ? i : order.length + 1;
    };
    const ineligible = fresh.filter((a) => isProtocolIneligible(a.providerId, a.note ?? ""));
    const candidates = fresh
      .filter((a) => a.enabled && a.cooldownUntilMs <= Date.now() && !tried.has(a.id)
        && !isProtocolIneligible(a.providerId, a.note ?? ""))
      .sort((a, b) => rank(a) - rank(b)
        || (a as unknown as { lastOkMs: number }).lastOkMs
          - (b as unknown as { lastOkMs: number }).lastOkMs);
    const acc = candidates[0];
    // ModelRouter 档位账号优先（首试），但已知 Ineligible 的不派发
    const routedBad = routed?.accountUuid
      ? ineligible.some((a) => a.providerId === routed.providerId
          && a.accountUuid === routed.accountUuid) : false;
    const pid = (attempt === 0 && !routedBad && routed?.providerId)
      || acc?.providerId || item.providerId || fallbackProvider;
    const uuid = (attempt === 0 && !routedBad && routed?.accountUuid)
      || acc?.accountUuid || item.accountUuid || fallbackUuid;
    // 能力路由理由落卡：选了谁、能力、来源、避开了什么
    {
      const cap = item.mediaKind === "image" ? "生图"
        : item.mediaKind === "video" ? "视频" : `文本/${item.kind}`;
      const source = attempt === 0 && !routedBad && routed?.providerId === pid
          && routed?.accountUuid === uuid
        ? `ModelRouter ${routed.tier || "默认"}档`
        : acc && acc.providerId === pid && acc.accountUuid === uuid
          ? (order.indexOf(`${acc.providerId}:${acc.accountUuid}`) >= 0
              ? `账号池 fallback 顺序第 ${rank(acc) + 1} 位`
              : "账号池可用候选（负载排序）")
        : item.providerId === pid && item.accountUuid === uuid
          ? "节点指派账号" : "总控/界面所选账号";
      const cooling = fresh.filter((a) => a.enabled
        && a.cooldownUntilMs > Date.now()).length;
      routeReasons.set(item.nodeId, { at: Date.now(), text:
        `执行账号 ${pid || "未指派"} · 能力 ${cap} · 选择理由：${source}`
        + `${ineligible.length ? `；已避开 ${ineligible.length} 个已知 Ineligible 账号` : "；无已知 Ineligible 候选"}`
        + `${cooling ? `；${cooling} 个账号冷却中跳过` : ""}`
        + `${attempt > 0 ? `；第 ${attempt + 1} 次尝试（换账号）` : ""}` });
    }
    // 无池候选且落点账号已知 Ineligible：明确失败，不切回重蹈覆辙
    // （媒体已全部落账的续跑不派发，不受账号状态影响）
    if (!recoveredReply && !acc && (isProtocolIneligible(pid)
        || ineligible.some((a) => a.providerId === pid
        && a.accountUuid === uuid))) {
      failures.push(`【确定性拒绝】账号 ${pid} 协议派发已知不符合资格（Ineligible），已排除出派发候选；`
        + "请换其他账号，或在账号池手动开关该账号清除标记后重试（网页模式不受影响）");
      break;
    }
    if (!recoveredReply && (!pid || !uuid)) {
      failures.push("【确定性拒绝】未指派账号且账号池为空：请填派发 providerId+uuid 或把账号加入账号池后重跑");
      break;
    }
    if (acc && !recoveredReply) tried.add(acc.id);
    // 每次账号尝试发送计一步（故障转移换号也计；续跑跳过不计）
    if (!recoveredReply && !(await stepTick())) return;
    try {
      // 第十一轮 LLMToolSelector：派发前选工具子集注入（每节点一次）
      if (attempt === 0 && !recoveredReply) {
        const sel = await invoke<{ enabled: boolean; mode: string }>(
          "agentos_tool_selector_get", { goalId: selected })
          .catch(() => null);
        if (sel?.enabled) {
          let selReply = "";
          if (sel.mode === "account") {
            const sp = await invoke<{ prompt: string }>(
              "agentos_tool_selector_prompt",
              { goalId: selected, task: item.title }).catch(() => null);
            if (sp?.prompt) {
              const selSince = Date.now();
              await invoke("send_direct_message",
                { providerId: pid, uuid, content: sp.prompt,
                  attachments: undefined });
              selReply = await waitReply(pid, uuid, selSince,
                runSecs, idleSecs).catch(() => "");
            }
          }
          const applied = await invoke<{ context: string;
            selected: string[]; source: string }>(
            "agentos_tool_selector_apply",
            { goalId: selected, task: item.title, reply: selReply })
            .catch(() => null);
          if (applied?.context) prompt = `${applied.context}\n${prompt}`;
        }
      }
      // 部分落账续跑：首发只点名缺失镜头（覆盖 prompt 里「全部镜头」
      // 的媒体指令），已完成镜头按幂等键跳过、不重复生成。
      let sendPrompt = prompt;
      if (!recoveredReply && mediaState && mediaState.totalRefs > 0) {
        const miss = mediaState.missingShots;
        sendPrompt = `${prompt}\n\n【续跑·逐镜头幂等】镜头 `
          + `${mediaState.doneShots.join("、") || "无"} 已完成并落账，`
          + "不要重复生成这些镜头（上文「全部镜头」要求以本段为准）。"
          + `本轮只生成缺失镜头 ${miss.join("、") || "无"}`
          + `${item.mediaKind === "image" ? "（每镜头 2 张候选）" : "（每镜头 1 段）"}`
          + `${item.mediaKind === "video" && !mediaState.spliceDone
            ? "，并另给 1 条按顺序拼接的完整成片" : ""}，`
          + "逐个标注镜头号。已完成媒体引用（仅作外观/画风一致性参考，"
          + `不要重新生成）：\n${mediaStateRefs(mediaState).join("\n")}`;
        message = `节点「${item.title}」续跑：已落账 `
          + `${mediaState.totalRefs}/${mediaExpected}，只补缺失镜头 `
          + `${miss.join("、") || "无"}`;
      }
      let reply = recoveredReply;
      if (!recoveredReply) {
        const since = Date.now();
        try {
          await invoke("send_direct_message",
            { providerId: pid, uuid, content: sendPrompt, attachments: undefined });
          reply = await waitReply(pid, uuid, since, runSecs, idleSecs);
        } catch (e) {
          // 超时/中断 partial 媒体先落账再抛，续跑不丢已生成镜头
          const partial = (e as Error & { partial?: string }).partial ?? "";
          if (partial) mediaState = await recordReplyMedia(item, mediaState, partial);
          throw e;
        }
        // 首轮回填立即逐镜头落账（检查点），再进补发
        mediaState = await recordReplyMedia(item, mediaState, reply);
      }
      // 阶段4 流式规则：默认只提示，拦截需用户在设置开启
      const stream = await invoke<{ action: string; note: string }>(
        "agentos_gov_stream_check", { text: reply }).catch(() => null);
      if (stream?.action === "block") throw new Error(stream.note);
      if (stream?.action === "warn") message = `节点「${item.title}」${stream.note}`;
      // 媒体逐批补发（模板 v5 重跑根因：单轮回复只回 4/16，账号单回复
      // 媒体上限；整节点重试只会再得 4 张）。数量不足时同账号点名缺失
      // 镜头逐批补发、聚合全部回复媒体，直到达标或连续两批无新增；
      // 仍不足由下方数量门判失败并命名缺失镜头，不冒充完成。
      if (!recoveredReply && item.mediaKind
          && (item.expectedMediaCount ?? 0) > 0) {
        const expected = item.expectedMediaCount ?? 0;
        // 已落账引用计入进度：续跑只补缺失，不从零累计
        let urls = canonicalMediaRefs([...mediaStateRefs(mediaState),
          ...extractMediaUrls(reply, item.mediaKind)]);
        let noGain = 0;
        // 每批只补 2 个镜头（图 4 张/视频 1 段）：v6 实测每批仍一次要
        // 全部缺失 7 镜头×2=14 张，与首轮同病，账号单轮上限下回填 1 张
        // 后两批无新增停。分小批逐批累计才补得满。
        const batchShots = item.mediaKind === "image" ? 2 : 1;
        const maxRounds = Math.min(20, expected + 4);
        for (let round = 0; urls.length < expected && round < maxRounds
            && noGain < 3; round++) {
          // 派发本批前查逐镜头状态（幂等键落账为据）：只点名未完成
          // 镜头；状态不可用时回退按数量推定缺失（既有行为）。
          const missAll = mediaState
            ? { shots: mediaState.missingShots,
                splice: item.mediaKind === "video" && !mediaState.spliceDone }
            : missingShots(item, urls.length);
          const miss = { shots: missAll.shots.slice(0, batchShots),
            splice: missAll.splice && missAll.shots.length <= batchShots };
          const missText = miss.shots.length
            ? `镜头 ${miss.shots.join("、")}` : "剩余媒体";
          if (!(await stepTick())) return;
          message = `节点「${item.title}」媒体 ${urls.length}/${expected}，`
            + `同账号补发${missText}（第 ${round + 1} 批）…`;
          const fillSince = Date.now();
          await invoke("send_direct_message", { providerId: pid, uuid,
            content: `上一轮只生成了 ${urls.length}/${expected} 个`
              + `${item.mediaKind === "image" ? "候选图" : "视频"}，还缺${missText}`
              + `${miss.splice ? "与 1 条按顺序拼接的完整成片" : ""}。`
              + `请只生成缺失的${missText}`
              + `${item.mediaKind === "image" ? "（每镜头 2 张候选）" : "（每镜头 1 段）"}`
              + `${miss.splice ? "，并另给 1 条拼接成片" : ""}，`
              + "逐个标注镜头号，不要重复已生成的镜头；其余要求（@Product 设定、"
              + "部件颜色、字幕、时长）与上一轮任务一致。"
              + `本批只生成这 ${miss.shots.length || 1} 个镜头，`
              + "不要一次生成全部缺失镜头。原任务（节选）：\n"
              + prompt.slice(0, 2000),
            attachments: undefined });
          let fill: string;
          try {
            fill = await waitReply(pid, uuid, fillSince, runSecs, idleSecs);
          } catch (e) {
            const partial = (e as Error & { partial?: string }).partial ?? "";
            if (partial) mediaState = await recordReplyMedia(item, mediaState, partial);
            throw e;
          }
          // 本批回填立即落账，下一批/重试据此跳过已完成镜头
          mediaState = await recordReplyMedia(item, mediaState, fill);
          const before = urls.length;
          urls = canonicalMediaRefs([...urls, ...mediaStateRefs(mediaState),
            ...extractMediaUrls(fill, item.mediaKind)]);
          reply = `${reply}\n【补发第 ${round + 1} 批】\n${fill}`;
          noGain = urls.length > before ? 0 : noGain + 1;
        }
      }
      const guardRequired = (document.getElementById("agentos-guard-required") as HTMLInputElement)?.value.trim() ?? "";
      const guardMin = Number((document.getElementById("agentos-guard-minlen") as HTMLInputElement)?.value ?? 0);
      const guardJson = (document.getElementById("agentos-guard-json") as HTMLInputElement)?.checked ?? false;
      if (guardRequired || guardMin > 0 || guardJson) {
        try {
          await invoke("agentos_guardrail_check",
            { output: reply, required: guardRequired, minLen: guardMin, needJson: guardJson });
        } catch (ge) {
          if (!(await stepTick())) return;
          const since2 = Date.now();
          await invoke("send_direct_message", { providerId: pid, uuid,
            content: `你的上一条回复未通过校验：${String(ge)}。请按要求重新输出完整结果。`,
            attachments: undefined });
          reply = await waitReply(pid, uuid, since2, runSecs, idleSecs);
          await invoke("agentos_guardrail_check",
            { output: reply, required: guardRequired, minLen: guardMin, needJson: guardJson });
        }
      }
      // 第十轮决策谓词+置信路由：rework 带原因重派一次，escalate 升级人工挂起
      const route = await invoke<{ route: string; reasons: string[];
        gateId: string }>("agentos_decision_route",
        { goalId: selected, nodeId: item.nodeId, text: reply })
        .catch(() => null);
      if (route?.route === "escalate") {
        recordTrace("awaiting_approval", reply,
          `低置信升级人工：${route.reasons.join("；")}`, failures.length);
        message = `节点「${item.title}」低置信升级人工（${route.reasons.join("；")}），` +
          "已建审批门、节点挂起等待处理";
        return;
      }
      if (route?.route === "rework") {
        if (!(await stepTick())) return;
        const since3 = Date.now();
        await invoke("send_direct_message", { providerId: pid, uuid,
          content: `你的上一条回复未通过决策校验：${route.reasons.join("；")}。` +
            "请修订后重新输出完整结果，并在结尾给出置信度（如 置信度：85%）。",
          attachments: undefined });
        reply = await waitReply(pid, uuid, since3, runSecs, idleSecs);
        const route2 = await invoke<{ route: string; reasons: string[] }>(
          "agentos_decision_route",
          { goalId: selected, nodeId: item.nodeId, text: reply })
          .catch(() => null);
        if (route2?.route === "escalate") {
          recordTrace("awaiting_approval", reply,
            `返工后仍低置信升级：${route2.reasons.join("；")}`, failures.length);
          message = `节点「${item.title}」返工后仍低置信，已升级人工挂起`;
          return;
        }
      }
      if (acc && !recoveredReply) await invoke("agentos_pool_report", { id: acc.id, ok: true, note: "" }).catch(() => {});
      // 第九轮 PII 中间件：输出段处理（落库前脱敏，block 命中走故障转移）
      reply = (await invoke<{ output: string }>("agentos_pii_apply",
        { goalId: selected, stage: "output", text: reply })).output;
      // 第十轮 information-flow：回复打标签 + 下游等级检查
      await invoke("agentos_flow_label_tag", { goalId: selected,
        source: `节点「${item.title}」`, origin: "account",
        text: reply, declared: "" }).catch(() => {});
      const flow = await invoke<{ decision: string; output: string;
        sensitivity: string; note: string }>("agentos_flow_check",
        { goalId: selected, text: reply }).catch(() => null);
      if (flow?.decision === "block") {
        throw new Error(`information-flow 拦截：${flow.note}`);
      }
      if (flow?.decision === "redact") reply = flow.output;
      // 第十轮 Rubric 自评：启用时评分，未达标带反馈返工（节点回 pending）
      let rubricTotal: number | null = null;
      const rub = await invoke<RubricPolicy>("agentos_rubric_get",
        { goalId: selected }).catch(() => null);
      if (rub?.enabled && item.kind !== "verify") {
        const ev = await invoke<{ total: number; action: string;
          iteration: number; feedback: string }>("agentos_rubric_evaluate",
          { goalId: selected, nodeId: item.nodeId, text: reply });
        rubricTotal = ev.total;
        if (ev.action === "rework") {
          recordTrace("rework", reply,
            `Rubric 第 ${ev.iteration} 轮 ${ev.total} 分未达标，带反馈返工`,
            failures.length);
          message = `节点「${item.title}」Rubric ${ev.total} 分未达标，` +
            "已带反馈返工（下轮自动重派）";
          return;
        }
        if (ev.action === "circuit_break") {
          await invoke("agentos_complete_node",
            { nodeId: item.nodeId, output: reply, cost: 1, passed: false });
          recordTrace("failed", reply,
            `Rubric 迭代达上限熔断（${ev.total} 分）`, failures.length);
          message = `节点「${item.title}」Rubric 返工达上限已熔断标失败`;
          return;
        }
      }
      // classify account 模式：回复必须选出预设类别，否则明确失败
      const output = item.kind === "classify"
        ? await invoke<string>("agentos_classify_reply",
            { config: item.config ?? "{}", reply })
        : reply;
      // 第十一轮确定性 verifier 先于模型 critique
      if (!["verify", "approval", "classify"].includes(item.kind)) {
        const vf = await invoke<{ enabled: boolean; action: string;
          critiquePrompt: string; note: string }>("agentos_verifier_check",
          { goalId: selected, nodeId: item.nodeId, text: reply })
          .catch(() => null);
        if (vf?.enabled && vf.action !== "pass"
          && vf.action !== "critique") {
          recordTrace(vf.action === "circuit_break" ? "failed" : "rework",
            reply, `Verifier：${vf.note}`, failures.length);
          message = `节点「${item.title}」${vf.note}`;
          return;
        }
        if (vf?.enabled && vf.action === "critique") {
          if (!(await stepTick())) return;
          const critSince = Date.now();
          await invoke("send_direct_message", { providerId: pid, uuid,
            content: vf.critiquePrompt, attachments: undefined });
          const critique = await waitReply(pid, uuid, critSince,
            runSecs, idleSecs);
          const crit = await invoke<{ action: string; note: string }>(
            "agentos_verifier_critique_result",
            { goalId: selected, nodeId: item.nodeId, critique });
          if (crit.action !== "pass") {
            recordTrace(crit.action === "circuit_break"
              ? "failed" : "rework", reply,
              `Verifier critique：${crit.note}`, failures.length);
            message = `节点「${item.title}」${crit.note}`;
            return;
          }
        }
      }
      // 第十二轮 Grounding 引用校验（rework/block 已由后端处理节点状态）
      if (!["verify", "approval", "classify"].includes(item.kind)) {
        const gr = await invoke<{ enabled: boolean; action: string;
          note: string }>("agentos_grounding_check",
          { goalId: selected, nodeId: item.nodeId, text: reply })
          .catch(() => null);
        if (gr?.enabled && gr.action !== "pass" && gr.action !== "warn") {
          recordTrace(gr.action === "rework" ? "rework" : "failed",
            reply, `Grounding：${gr.note}`, failures.length);
          message = `节点「${item.title}」${gr.note}`;
          return;
        }
      }
      // 结构化输出校验（研究条目3）：带货/研究报告关键节点产物按
      // 现有格式轻量校验（必填段落、JSON 块可解析、镜头/时长数字
      // 可提取、待确认清单）；失败把具体错误回喂同一账号重试至多
      // 2 次（每次计步数+预算账本），仍失败命名 structured_invalid
      // 判失败，不让结构不合法的产物进下游冒充完成。未确认参数
      // optional，校验不逼编数（见 structured.ts）。
      let structured = validateStructuredOutput(item, reply);
      let structuredRetries = 0;
      while (structured && !structured.ok && !recoveredReply
          && structuredRetries < STRUCTURED_MAX_RETRIES) {
        if (!(await stepTick())) return;
        structuredRetries++;
        message = `节点「${item.title}」结构化校验未过（${structured.errors.join("；")}），`
          + `同账号带错误回喂重试 ${structuredRetries}/${STRUCTURED_MAX_RETRIES}…`;
        const fbPrompt = structuredFeedbackPrompt(
          item.title, structured.errors, reply);
        const fbSince = Date.now();
        await invoke("send_direct_message",
          { providerId: pid, uuid, content: fbPrompt, attachments: undefined });
        reply = await waitReply(pid, uuid, fbSince, runSecs, idleSecs);
        reply = (await invoke<{ output: string }>("agentos_pii_apply",
          { goalId: selected, stage: "output", text: reply })).output;
        await invoke("agentos_token_budget_record",
          { goalId: selected, nodeId: item.nodeId, prompt: fbPrompt, reply,
            cacheHit: false }).catch(() => {});
        structured = validateStructuredOutput(item, reply);
      }
      if (structured && !structured.ok) {
        throw new Error(
          `structured_invalid:节点「${item.title}」结构化校验失败`
          + `（已同账号回喂重试 ${structuredRetries} 次仍不合法）：`
          + `${structured.errors.join("；")}。节点判失败，`
          + "不得以结构不合法的产物冒充完成。");
      }
      if (structuredRetries > 0) {
        message = `节点「${item.title}」结构化校验回喂重试 ${structuredRetries} 次后通过`;
      }
      // 真实媒体节点：回复必须含图片/视频链接或附件，否则明确失败，
      // 节点不得以纯文字假装完成（Build #17 关键帧/图生视频问题）
      let mediaUrls: string[] = [];
      if (item.mediaKind) {
        // 返工/校验重发可能替换 reply：先把其中新媒体落账，再按
        // 「已落账 ∪ 本轮回复」计数，续跑媒体不因 reply 替换丢失。
        if (!mediaState) mediaState = await fetchMediaShotState(item);
        mediaState = await recordReplyMedia(item, mediaState, reply);
        mediaUrls = canonicalMediaRefs([...mediaStateRefs(mediaState),
          ...extractMediaUrls(reply, item.mediaKind)]);
        if (!mediaUrls.length) {
          throw new Error(
            `media_missing:节点「${item.title}」未生成真实${item.mediaKind === "image" ? "图片" : "视频"}：` +
            `账号回复未包含${item.mediaKind === "image" ? "图片" : "视频"}链接/附件（只有文字）。` +
            `该账号可能不支持生成，请换生图/视频账号后从此节点重跑。回复摘要：${reply.slice(0, 120)}`);
        }
        // 数量判定（Build #25：关键帧4/16、视频缺镜头7/8却100%）：
        // 期望数由后端按分镜镜头数算（图=镜头×2，视频=段数+1拼接成片），
        // 不足判失败可重试，不标完成。去重后计数。
        const expected = item.expectedMediaCount ?? 0;
        const got = mediaUrls.length;
        if (expected <= 0) {
          throw new Error(
            `media_incomplete:节点「${item.title}」无法验收：分镜镜头数未解析出`
            + `（期望媒体数=0），实际回填 ${got} 个。镜头数未知时不得放行冒充完成；`
            + "请确认剧本/分镜产出含明确镜头编号（如镜头1…镜头8）后从此节点重跑。");
        }
        if (got < expected) {
          throw new Error(
            `media_incomplete:节点「${item.title}」媒体数量不足：期望至少 ${expected} 个` +
            `${item.mediaKind === "image" ? "候选图（每镜头2张）" : "视频（每镜头一段+1条拼接成片）"}` +
            `${item.shotCount ? `，分镜共 ${item.shotCount} 镜头` : ""}，实际只回填 ${got} 个`
            + `${(mediaState?.missingShots.length
                ? mediaState.missingShots : missingShots(item, got).shots).length
              ? `，缺失镜头 ${(mediaState?.missingShots.length
                  ? mediaState.missingShots
                  : missingShots(item, got).shots).join("、")}` : ""}`
            + `${mediaState
                ? (item.mediaKind === "video" && !mediaState.spliceDone
                    ? "与拼接成片" : "")
                : (missingShots(item, got).splice ? "与拼接成片" : "")}。` +
            `已回填镜头已逐镜头落账，节点判失败，可重试/换账号续跑只补缺失镜头，不得以部分产出冒充完成。`);
        }
      }
      if (item.mediaKind === "video" && mediaState && !mediaState.spliceDone) {
        throw new Error(
          `media_incomplete:节点「${item.title}」缺拼接成片：视频段已回填 `
          + `${mediaUrls.length} 个，但无按顺序拼接的完整成片落账。`
          + "只有分段/Take 预览不算完成，节点判失败，可重试续跑只补拼接成片。");
      }
      // verify/Lint 判定：先查否定结论——「不通过」含「通过」，
      // 旧正则误判 Lint 不通过为通过、带病进生成（v11 实测）。
      const verifyFailed = /不通过|未通过|不达标|严重项[^。\n]{0,12}(不通过|未过)|结论[:：]\s*(不通过|未通过|fail)|\bfail(ed)?\b/i.test(reply);
      const passed = item.kind !== "verify"
        || (!verifyFailed && /通过|pass/i.test(reply));
      // 第十一轮用量与实验结果落账
      await invoke("agentos_token_budget_record",
        { goalId: selected, nodeId: item.nodeId, prompt, reply,
          cacheHit: budget?.cacheHit ?? false }).catch(() => {});
      if (expAssign?.enabled) {
        await invoke("agentos_experiment_record",
          { goalId: selected, nodeId: item.nodeId, arm: expAssign.arm,
            score: rubricTotal ?? (passed ? 100 : 0), passed })
          .catch(() => {});
      }
      const finalOutput = mediaUrls.length
        ? `【生成${item.mediaKind === "image" ? "图片" : "视频"}】\n${mediaUrls.join("\n")}\n\n${output}`
        : output;
      // 预算按已派发节点计 1 次调用（估算），不再恒为 0
      await invoke("agentos_complete_node",
        { nodeId: item.nodeId, output: finalOutput, cost: 1, passed });
      if (passed) clearDispatchCircuit(selected, item.nodeId);
      recordTrace(passed ? "done" : "failed", finalOutput,
        structuredRetries > 0
          ? `结构化校验回喂重试 ${structuredRetries} 次后通过` : "",
        failures.length + structuredRetries);
      return;
    } catch (e) {
      const msg = String(e);
      const reason = msg.includes("idle_timeout:") ? "idle"
        : msg.includes("run_timeout:") ? "run" : "";
      if (reason && toPolicy && toPolicy.onTimeout !== "fail") {
        // skip/compensate：上报后端路由（补偿节点下轮派发），不整图失败
        const partial = (e as Error & { partial?: string }).partial ?? "";
        const r = await invoke<{ action: string }>(
          "agentos_node_timeout_report",
          { nodeId: item.nodeId, reason, partialOutput: partial })
          .catch(() => null);
        if (r) {
          recordTrace(r.action === "skip" ? "skipped" : "compensated",
            partial, msg, failures.length);
          message = `节点「${item.title}」${reason} 超时，已按策略 ${r.action} 处理`;
          return;
        }
      }
      if (reason) lastTimeout = { reason,
        partial: (e as Error & { partial?: string }).partial ?? "" };
      const cls = classifyFailure(msg);
      failures.push(`【${cls.label}】${acc ? acc.label || acc.id.slice(0, 6) : pid}: ${msg}`);
      // 资格失败标记必须落池：画布派发走 fallback 单账号、账号常不在池
      // 里，旧版只在 acc 存在时 pool_report，标记从未写入，默认派发与
      // 换账号重试反复切回已知 Ineligible 小豆（v6 实测根因）。
      if (!acc && pid && uuid && isIneligibleNote(msg)) {
        const poolNow = await invoke<PoolAcc[]>("agentos_pool_list")
          .catch(() => [] as PoolAcc[]);
        const exist = poolNow.find((a) => a.providerId === pid
          && a.accountUuid === uuid);
        const target = exist ?? await invoke<PoolAcc>("agentos_pool_add",
          { providerId: pid, accountUuid: uuid, label: pid })
          .catch(() => null);
        if (target) await invoke("agentos_pool_report",
          { id: target.id, ok: false, note: msg }).catch(() => {});
      }
      if (acc) {
        await invoke("agentos_pool_report",
          { id: acc.id, ok: false, note: msg }).catch(() => {});
        // 阶段4 接力切号裁决：自动切号默认关，关时不换号、停待用户处理
        const dec = await invoke<{ allowed: boolean; note: string }>(
          "agentos_gov_switch_decide",
          { goalId: selected, nodeTitle: item.title,
            fromAccount: acc.label || acc.id.slice(0, 6),
            toAccount: "下一个账号", reason: msg.slice(0, 200) })
          .catch(() => null);
        if (dec && !dec.allowed) {
          message = `【${cls.label}】节点「${item.title}」账号失败：${msg}。${cls.advice}。${dec.note}`;
          recordTrace("failed", "", msg, failures.length);
          break;
        }
        continue; // 自动切号已开启：换下一个账号（已留审计事件）
      }
      break;
    }
  }
  if (lastTimeout) {
    // fail 策略且全部账号超时：上报标记节点失败（不再悬在 running）
    await invoke("agentos_node_timeout_report",
      { nodeId: item.nodeId, reason: lastTimeout.reason,
        partialOutput: lastTimeout.partial }).catch(() => {});
  } else {
    // 全部尝试失败：节点明确标失败（保留错误信息，可从此节点重跑），
    // 不悬在 running、不假装完成；预算按已派发估算计 1
    await invoke("agentos_complete_node",
      { nodeId: item.nodeId, cost: 1, passed: false,
        output: `失败：${failures.join(" | ")}` }).catch(() => {});
  }
  recordTrace("failed", "", `${failureTag(failures[failures.length - 1] ?? "")} ${failures.join(" | ")}`, failures.length);
  throw new Error(`全部账号派发失败：${failures.join(" | ")}`);
}

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "agentos-refresh") void refresh();
  if (t.id === "agentos-create") {
    const title = (document.getElementById("agentos-title") as HTMLInputElement)?.value ?? "";
    const template = (document.getElementById("agentos-template") as HTMLSelectElement)?.value ?? "peer";
    const budget = Number((document.getElementById("agentos-budget") as HTMLInputElement)?.value ?? 0);
    void invoke<Goal>("agentos_create_goal",
      { title, input: title, template, budgetLimit: budget })
      .then((g) => { selected = g.id; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-advance" && selected) {
    void invoke("agentos_advance", { goalId: selected }).then(refresh);
  }
  const goalId = t.dataset.agentosGoal;
  if (goalId) { selected = goalId; void refresh(); }
  const approveId = t.dataset.agentosApprove;
  if (approveId) {
    void invoke("agentos_approve_node", { nodeId: approveId, approved: true }).then(refresh);
  }

  if (t.id === "agentos-dispatch") void dispatchAll();
  if (t.id === "agentos-resume") {
    void invoke("agentos_resume_paused", { budgetTopup: 10 })
      .then((n) => { message = `已恢复 ${n} 个暂停目标`; return refresh(); });
  }
  if (t.id === "agentos-kb-import-file") {
    const path = (document.getElementById("agentos-kb-file") as HTMLInputElement)?.value.trim();
    if (path) void invoke("agentos_kb_import_file", { collection: "", path })
      .then((n) => { message = `已导入 ${n} 块`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-kb-import-url") {
    const url = (document.getElementById("agentos-kb-url") as HTMLInputElement)?.value.trim();
    if (url) void invoke("agentos_kb_import_url", { collection: "", url })
      .then((n) => { message = `已导入 ${n} 块`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-kb-search") {
    const query = (document.getElementById("agentos-kb-query") as HTMLInputElement)?.value.trim();
    if (query) void invoke<KbHit[]>("agentos_kb_search_smart",
      { collection: "", query, topK: 5 })
      .then((hits) => { kbHits = hits; return refresh(); });
  }
  if (t.id === "agentos-emb-save") {
    const baseUrl = (document.getElementById("agentos-emb-base") as HTMLInputElement)?.value.trim();
    const model = (document.getElementById("agentos-emb-model") as HTMLInputElement)?.value.trim();
    const apiKey = (document.getElementById("agentos-emb-key") as HTMLInputElement)?.value;
    const provider = baseUrl?.includes("localhost") || baseUrl?.includes("127.0.0.1") ? "local" : "api";
    void invoke("agentos_embedding_set",
      { config: { provider, baseUrl, apiKey, model } })
      .then(() => invoke("agentos_kb_reindex"))
      .then((n) => { message = `向量索引重建完成：${n} 块`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-wh-start") {
    const token = (document.getElementById("agentos-wh-token") as HTMLInputElement)?.value;
    if (token) void invoke("agentos_webhook_config", { port: 18787, token })
      .then(() => invoke("agentos_webhook_start"))
      .then((r) => { message = `Webhook: ${r}`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-trigger-save") {
    const keyword = (document.getElementById("agentos-trigger-kw") as HTMLInputElement)?.value.trim();
    if (keyword) void invoke("agentos_trigger_config", { keyword, template: "peer" })
      .then(() => { message = "触发关键词已保存"; return refresh(); });
  }
  if (t.id === "agentos-enc-run") {
    const path = (document.getElementById("agentos-enc-path") as HTMLInputElement)?.value.trim();
    const passphrase = (document.getElementById("agentos-enc-pass") as HTMLInputElement)?.value;
    if (path && passphrase) void invoke("agentos_encrypt_backup", { path, passphrase })
      .then((out) => { message = `加密备份已生成：${out}`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
});

// ---------- 能力增强卡片事件 ----------
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-pool-add") {
    void invoke("agentos_pool_add", {
      providerId: val("agentos-pool-provider"),
      accountUuid: val("agentos-pool-account"),
      label: val("agentos-pool-label"),
    }).then(() => { message = "已加入账号池"; return refresh(); }).catch(fail);
  }
  if (t.dataset.agentosPoolDel) {
    void invoke("agentos_pool_remove", { id: t.dataset.agentosPoolDel }).then(refresh).catch(fail);
  }
  if (t.dataset.agentosPoolToggle) {
    const [id, en] = t.dataset.agentosPoolToggle.split(":");
    void invoke("agentos_pool_toggle", { id, enabled: en === "1" }).then(refresh).catch(fail);
  }
  if (t.id === "agentos-policy-save") {
    void invoke("agentos_dispatch_policy_set", { policy: {
      timeoutSecs: Number(val("agentos-policy-timeout")) || 360,
      maxConcurrency: Number(val("agentos-policy-conc")) || 3,
      maxAttempts: 0,
    } }).then(() => { message = "派发策略已保存"; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-cmd-run") {
    const title = val("agentos-cmd-title");
    const input = val("agentos-cmd-input") || title;
    const providerId = val("agentos-provider");
    const accountUuid = val("agentos-account");
    if (!title) { message = "先填目标标题"; void refresh(); return; }
    void (async () => {
      const prompt = await invoke<string>("agentos_plan_prompt", { title, input });
      const acc = pool.find((a) => a.enabled && a.cooldownUntilMs <= Date.now());
      const pid = acc?.providerId || providerId;
      const uuid = acc?.accountUuid || accountUuid;
      if (!pid || !uuid) throw new Error("指挥官需要账号：先加账号池或填上方单账号");
      const since = Date.now();
      await invoke("send_direct_message",
        { providerId: pid, uuid, content: prompt, attachments: undefined });
      const reply = await waitReply(pid, uuid, since);
      const g = await invoke<Goal>("agentos_create_goal_from_plan",
        { title, input, planText: reply, budgetLimit: 10 });
      selected = g.id;
      message = "指挥官计划已生成，先在任务节点里批准「确认指挥官计划」再派发";
      await refresh();
    })().catch(fail);
  }
  if (t.id === "agentos-mem-add") {
    void invoke("agentos_memory_add", {
      scope: "global", title: val("agentos-mem-title"), content: val("agentos-mem-content"),
    }).then(() => { message = "记忆已添加"; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-mem-distill" && selected) {
    void invoke("agentos_memory_distill", { goalId: selected })
      .then(() => { message = "已沉淀为长期记忆"; return refresh(); }).catch(fail);
  }
  if (t.dataset.agentosMemDel) {
    void invoke("agentos_memory_delete", { id: t.dataset.agentosMemDel }).then(refresh).catch(fail);
  }
  if (t.id === "agentos-report" && selected) {
    void invoke<string>("agentos_goal_report", { goalId: selected })
      .then((r) => { report = r; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-tool-list") {
    void invoke<string[]>("agentos_tool_file_list", { rel: val("agentos-tool-path") })
      .then((names) => { toolOut = names.join("\n") || "（空目录）"; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-tool-read") {
    void invoke<string>("agentos_tool_file_read", { rel: val("agentos-tool-path") })
      .then((text) => { toolOut = text; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-tool-write") {
    const approved = (document.getElementById("agentos-tool-approved") as HTMLInputElement)?.checked ?? false;
    void invoke<string>("agentos_tool_file_write", {
      rel: val("agentos-tool-path"), content: val("agentos-tool-content"), approved,
    }).then((p) => { toolOut = `已写入 ${p}`; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-tool-http") {
    void invoke<string>("agentos_tool_http_get", { url: val("agentos-tool-url") })
      .then((text) => { toolOut = text; return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-sch-add") {
    const preset = (document.getElementById("agentos-sch-preset") as HTMLSelectElement)?.value;
    const cron = preset === "custom" ? val("agentos-sch-cron") : preset;
    const input = val("agentos-sch-input");
    const overlapPolicy = (document.getElementById("agentos-sch-overlap") as HTMLSelectElement)?.value ?? "skip";
    const parallelLimit = Number((document.getElementById("agentos-sch-parallel") as HTMLInputElement)?.value) || 1;
    const backfill = (document.getElementById("agentos-sch-backfill") as HTMLInputElement)?.checked ?? false;
    void invoke("agentos_schedule_add", {
      name: input.slice(0, 30) || "定时目标", cron, template: "peer",
      input, missedPolicy: backfill ? "backfill" : "skip",
      overlapPolicy, parallelLimit, backfill,
    }).then(() => { message = "定时已添加"; return refresh(); }).catch(fail);
  }
  if (t.dataset.agentosSchDel) {
    void invoke("agentos_schedule_delete", { id: t.dataset.agentosSchDel }).then(refresh).catch(fail);
  }
  if (t.dataset.agentosSchToggle) {
    const [id, en] = t.dataset.agentosSchToggle.split(":");
    void invoke("agentos_schedule_toggle", { id, enabled: en === "1" }).then(refresh).catch(fail);
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  if (t.id === "agentos-note-save") {
    const approved = (document.getElementById("agentos-note-approved") as HTMLInputElement)?.checked ?? false;
    void invoke("agentos_tool_note_save", {
      title: val("agentos-note-title"), content: val("agentos-note-content"),
      tags: ["AgentOS"], approved,
    }).then(() => { message = "已保存到笔记本"; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosNoteRead) {
    void invoke<{ title: string; content: string }>(
      "agentos_tool_note_read", { noteId: t.dataset.agentosNoteRead })
      .then((n) => { toolOut = `# ${n.title}\n\n${n.content}`; message = "笔记全文见沙箱工具输出区"; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-notify-enabled") {
    const enabled = (t as HTMLInputElement).checked;
    void invoke("agentos_notify_settings_set", { enabled })
      .then(() => { notifyEnabled = enabled; message = enabled ? "失败系统通知已开" : "失败系统通知已关"; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.dataset.agentosRerun && selected) {
    void invoke<number>("agentos_rerun_from_node",
      { goalId: selected, nodeId: t.dataset.agentosRerun })
      .then((n) => { message = `已重置 ${n} 个节点（上游保留），点派发续跑`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-replay" && selected) {
    void invoke<{ seq: number; kind: string; payload: string; createdAtMs: number }[]>(
      "agentos_list_events", { goalId: selected, afterSeq: 0 })
      .then((events) => {
        replay = events.map((e) =>
          `#${e.seq} ${new Date(e.createdAtMs).toLocaleTimeString()} ${e.kind} ${e.payload.slice(0, 160)}`,
        ).join("\n") || "暂无事件";
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-compare-run") {
    const prompt = (document.getElementById("agentos-compare-prompt") as HTMLInputElement)?.value.trim();
    const accs = pool.filter((a) => a.enabled);
    if (!prompt) { message = "先填对比 prompt"; void refresh(); return; }
    if (!accs.length) { message = "账号池为空，先添加账号再对比"; void refresh(); return; }
    message = `并发对比 ${accs.length} 个账号中…`; void refresh();
    void Promise.all(accs.map(async (a) => {
      try {
        const since = Date.now();
        await invoke("send_direct_message",
          { providerId: a.providerId, uuid: a.accountUuid, content: prompt, attachments: undefined });
        const reply = await waitReply(a.providerId, a.accountUuid, since);
        return { label: `${a.label || a.accountUuid.slice(0, 8)}（${a.providerId}）`, reply };
      } catch (e) {
        return { label: `${a.label || a.accountUuid.slice(0, 8)}（${a.providerId}）`, reply: `失败：${String(e)}` };
      }
    })).then((out) => { compareOut = out; message = "对比完成"; return refresh(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "agentos-compare-score" && compareOut.length) {
    const required = (document.getElementById("agentos-compare-keys") as HTMLInputElement)?.value ?? "";
    void invoke<number[]>("agentos_eval_outputs",
      { outputs: compareOut.map((c) => c.reply), required })
      .then((scores) => {
        compareOut = compareOut.map((c, i) => ({ ...c, score: scores[i] }))
          .sort((a, b) => (b.score ?? 0) - (a.score ?? 0));
        message = "评分完成（关键词覆盖+长度+结构）";
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "agentos-var-set" && selected) {
    const name = (document.getElementById("agentos-var-name") as HTMLInputElement)?.value.trim();
    const value = (document.getElementById("agentos-var-value") as HTMLInputElement)?.value ?? "";
    if (name) {
      goalVars[name] = value;
      void invoke("agentos_goal_vars_set", { goalId: selected, vars: goalVars })
        .then(() => { message = `上下文变量 {{${name}}} 已设置，派发时自动替换`; return refresh(); })
        .catch((e) => { message = String(e); void refresh(); });
    }
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "agentos-eval-save" && compareOut.length) {
    const prompt = (document.getElementById("agentos-compare-prompt") as HTMLInputElement)?.value ?? "";
    const required = (document.getElementById("agentos-compare-keys") as HTMLInputElement)?.value ?? "";
    void invoke("agentos_eval_save", { prompt, required,
      results: JSON.stringify(compareOut) })
      .then(() => { message = "评测已保存，可与后续运行对比"; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "agentos-events-export" && selected) {
    void invoke<string>("agentos_events_export", { goalId: selected })
      .then(async (jsonl) => {
        await navigator.clipboard.writeText(jsonl).catch(() => {});
        message = `事件流已复制（${jsonl ? jsonl.split("\n").length : 0} 条 JSONL）`;
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "agentos-sweep-run") {
    const template = (document.getElementById("agentos-sweep-template") as HTMLInputElement)?.value ?? "";
    const values = (document.getElementById("agentos-sweep-values") as HTMLTextAreaElement)?.value ?? "";
    const acc = pool.find((a) => a.enabled);
    if (!acc) { message = "账号池为空，先添加账号再扫描"; void refresh(); return; }
    void invoke<string[]>("agentos_sweep_expand", { template, values })
      .then(async (prompts) => {
        if (!prompts.length) { message = "扫描参数为空"; return refresh(); }
        message = `参数扫描 ${prompts.length} 组中…`; await refresh();
        const out: { label: string; reply: string }[] = [];
        for (const prompt of prompts) {
          try {
            const since = Date.now();
            await invoke("send_direct_message", { providerId: acc.providerId,
              uuid: acc.accountUuid, content: prompt, attachments: undefined });
            out.push({ label: prompt, reply: await waitReply(acc.providerId, acc.accountUuid, since) });
          } catch (e) {
            out.push({ label: prompt, reply: `失败：${String(e)}` });
          }
        }
        compareOut = out;
        message = "参数扫描完成，可自动评分对比";
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "agentos-traces-clear" && selected) {
    void invoke("agentos_traces_clear", { scope: "goal", ownerId: selected })
      .then(refresh).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-app-run" && selected && !dispatching) {
    const values: Record<string, string> = {};
    document.querySelectorAll<HTMLInputElement | HTMLSelectElement>("[data-goal-app-param]")
      .forEach((el) => {
        values[el.dataset.goalAppParam!] =
          el instanceof HTMLInputElement && el.type === "checkbox"
            ? String(el.checked) : el.value;
      });
    const pid = (document.getElementById("agentos-app-provider") as HTMLInputElement)?.value.trim() ?? "";
    const uid = (document.getElementById("agentos-app-account") as HTMLInputElement)?.value.trim() ?? "";
    const pidEl = document.getElementById("agentos-provider") as HTMLInputElement | null;
    const uidEl = document.getElementById("agentos-account") as HTMLInputElement | null;
    if (pidEl && pid) pidEl.value = pid;
    if (uidEl && uid) uidEl.value = uid;
    void invoke("agentos_app_apply", { scope: "goal", ownerId: selected, values })
      .then(() => dispatchAll())
      .catch((e) => { message = `App Mode 参数校验失败：${String(e)}`; void refresh(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "agentos-prov-view" && selected) {
    void invoke<Provenance>("agentos_provenance_get", { scope: "goal", ownerId: selected })
      .then((p) => { provenance = p; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  const fmt = t.id === "agentos-prov-export-json" ? "json"
    : t.id === "agentos-prov-export-md" ? "markdown" : "";
  if (fmt && selected) {
    void invoke<string>("agentos_export_artifact",
      { scope: "goal", ownerId: selected, format: fmt })
      .then(async (text) => {
        await navigator.clipboard.writeText(text).catch(() => {});
        report = text;
        message = `产物 ${fmt} 已复制（带脱敏溯源块），全文见运行报告区`;
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  if (t.id === "agentos-mcp-publish-on") {
    const enabled = (t as HTMLInputElement).checked;
    void invoke("agentos_mcp_publish_set", { enabled, token: "" })
      .then(() => { message = enabled
        ? "MCP 发布已开（确保生成 token 并启动本地监听）" : "MCP 发布已关";
        return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-mcp-token-gen") {
    void invoke<{ token: string | null }>("agentos_mcp_publish_set",
      { enabled: mcpPublish?.enabled ?? false, token: "__generate__" })
      .then(async (r) => {
        if (r.token) await navigator.clipboard.writeText(r.token).catch(() => {});
        mcpOut = r.token
          ? `新 MCP token（仅显示一次，已复制）：${r.token}` : "token 生成失败";
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-mcp-export") {
    void invoke<string>("agentos_mcp_publish_export")
      .then(async (text) => {
        await navigator.clipboard.writeText(text).catch(() => {});
        mcpOut = text; message = "MCP 客户端配置已复制（token 为占位符）";
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-mcp-add") {
    void invoke("agentos_mcp_server_add", {
      name: val("agentos-mcp-name"), url: val("agentos-mcp-url"),
      toolsJson: (document.getElementById("agentos-mcp-tools") as HTMLTextAreaElement)?.value ?? "",
      credentialRef: val("agentos-mcp-cred"),
    }).then(() => { message = "MCP server 已登记"; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosMcpDiscover) {
    void invoke<McpServer>("agentos_mcp_server_discover",
      { id: t.dataset.agentosMcpDiscover })
      .then((sv) => { message = `已发现 ${sv.tools.length} 个工具`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosMcpPick) {
    mcpCallServer = t.dataset.agentosMcpPick;
    message = "已选为调用目标，填工具名与 arguments 后点「调用工具」";
    void refresh();
  }
  if (t.dataset.agentosMcpToggle) {
    const [id, en] = t.dataset.agentosMcpToggle.split(":");
    void invoke("agentos_mcp_server_toggle", { id, enabled: en === "1" })
      .then(refresh).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosMcpDel) {
    void invoke("agentos_mcp_server_delete", { id: t.dataset.agentosMcpDel })
      .then(refresh).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-mcp-call") {
    const serverId = mcpCallServer || mcpServers.find((x) => x.enabled)?.id || "";
    if (!serverId) { message = "先登记并选择 MCP server"; void refresh(); return; }
    void invoke<string>("agentos_mcp_tool_call", {
      serverId, tool: val("agentos-mcp-call-tool"),
      argumentsJson: val("agentos-mcp-call-args") || "{}",
      timeoutSecs: Number(val("agentos-mcp-call-timeout")) || 30,
    }).then((out) => { mcpOut = out; return refresh(); })
      .catch((e) => { mcpOut = `调用失败：${String(e)}`; void refresh(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value ?? "";
  if (t.id === "agentos-cred-unlock") {
    void invoke("agentos_credential_unlock", { passphrase: val("agentos-cred-pass") })
      .then(() => { message = "凭据库已解锁（口令只驻内存）"; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-cred-lock") {
    void invoke("agentos_credential_lock")
      .then(() => { message = "凭据库已锁定"; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-cred-migrate") {
    void invoke<string[]>("agentos_credential_migrate")
      .then((done) => { message = done.length
        ? `已迁移入凭据库：${done.join("、")}（普通配置只剩引用）`
        : "无明文敏感配置可迁移"; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-cred-set") {
    void invoke<string>("agentos_credential_set", {
      name: val("agentos-cred-name").trim(),
      kind: val("agentos-cred-kind").trim() || "generic",
      value: val("agentos-cred-value"),
    }).then((r) => { message = `已存入凭据库，引用 ${r}（MCP 登记时填此引用）`; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosCredDel) {
    void invoke("agentos_credential_delete", { name: t.dataset.agentosCredDel })
      .then(refresh).catch((e) => { message = String(e); void refresh(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.dataset.agentosSchPolicySave) {
    const id = t.dataset.agentosSchPolicySave;
    const policy = document.querySelector<HTMLSelectElement>(
      `[data-agentos-sch-policy="${id}"]`)?.value ?? "skip";
    const limit = Number(document.querySelector<HTMLInputElement>(
      `[data-agentos-sch-limit="${id}"]`)?.value) || 1;
    const backfill = document.querySelector<HTMLInputElement>(
      `[data-agentos-sch-backfill="${id}"]`)?.checked ?? false;
    void invoke("agentos_schedule_update_policy",
      { id, overlapPolicy: policy, parallelLimit: limit, backfill })
      .then(() => { message = "重叠策略已保存"; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
});

// 定时 due 轮询：每分钟按重叠策略/backfill 触发并建目标，决策记触发日志
let schedulePollerStarted = false;
function startSchedulePoller(): void {
  if (schedulePollerStarted) return;
  schedulePollerStarted = true;
  const poll = () => {
    void invoke<{ name: string }[]>("agentos_schedule_due")
      .then((fired) => {
        if (fired.length) {
          message = `定时触发 ${fired.length} 次：${fired.map((f) => f.name).join("、")}（已创建目标）`;
          return refresh();
        }
      }).catch(() => {});
    // 阶段5 自动化触发扫描（同节奏）；派发动作走既有 dispatchGoal
    void invoke<{ triggerName: string; action: string; goalId: string;
      detail: string; ok: boolean }[]>("agentos_auto_scan")
      .then(async (fired) => {
        if (!fired.length) return;
        message = `自动化触发 ${fired.length} 次：${fired.map(
          (f) => `${f.triggerName} ${f.detail}`).join("；")}`;
        for (const f of fired) {
          if (f.ok && f.action === "dispatch_goal" && f.goalId) {
            const acc = pool.find((a) => a.enabled);
            const prov = (document.getElementById("agentos-provider") as HTMLInputElement)?.value.trim();
            const uuid = (document.getElementById("agentos-account") as HTMLInputElement)?.value.trim();
            const p = acc?.providerId || prov, u = acc?.accountUuid || uuid;
            if (p && u) {
              await dispatchGoal(f.goalId, p, u).catch((e) => {
                message = `触发派发失败：${String(e)}`;
              });
            } else {
              message = "触发器请求派发，但账号池为空且未填派发账号，已跳过（目标保持待派发）";
            }
          }
        }
        return refresh();
      }).catch(() => {});
  };
  poll();
  setInterval(poll, 60_000);
}
startSchedulePoller();

// 阶段5 交互：触发器/回写/速问/回放
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const done = (m: string) => { stage5Out = m; message = m; return refresh(); };
  const fail = (e: unknown) => { stage5Out = String(e); message = String(e); void refresh(); };
  if (t.id === "auto-add") {
    void invoke("agentos_auto_trigger_save", { trigger: {
      id: "", name: val("auto-name"), kind: val("auto-kind"),
      condition: val("auto-condition"), action: val("auto-action"),
      actionTitle: val("auto-title"), actionInput: "", template: "peer",
      budgetLimit: Number(val("auto-budget")) || 0,
      budgetCap: Number(val("auto-cap")) || 0,
      targetGoalId: val("auto-target"),
      cooldownSecs: Number(val("auto-cooldown")) || 0,
      enabled: false, nextRunMs: 0, lastFiredMs: 0, lastResult: "",
    } }).then(() => done("触发器已新建（默认关，在列表开启）")).catch(fail);
  }
  if (t.id === "auto-scan") {
    void invoke<{ triggerName: string; detail: string }[]>("agentos_auto_scan")
      .then((f) => done(f.length
        ? `扫描触发 ${f.length} 次：${f.map((x) => `${x.triggerName} ${x.detail}`).join("；")}`
        : "扫描完成：无触发（未开启/未到期/无变化）")).catch(fail);
  }
  if (t.dataset.autoToggle) {
    const [id, on] = t.dataset.autoToggle.split(":");
    void invoke("agentos_auto_trigger_toggle", { id, enabled: on === "1" })
      .then(() => done(on === "1" ? "触发器已开启" : "触发器已关闭")).catch(fail);
  }
  if (t.dataset.autoDel) {
    void invoke("agentos_auto_trigger_delete", { id: t.dataset.autoDel })
      .then(() => done("触发器已删除")).catch(fail);
  }
  if (t.id === "wb-generate" && selected) {
    void invoke<number>("agentos_writeback_generate", { goalId: selected })
      .then((n) => done(n ? `已生成 ${n} 条待回写` : "无新待回写（已生成或无产物）"))
      .catch(fail);
  }
  if (t.dataset.wbApprove) {
    void invoke<string>("agentos_writeback_decide",
      { id: t.dataset.wbApprove, approved: true }).then(done).catch(fail);
  }
  if (t.dataset.wbReject) {
    void invoke<string>("agentos_writeback_decide",
      { id: t.dataset.wbReject, approved: false }).then(done).catch(fail);
  }
  if (t.id === "quick-save") {
    const enabled = (document.getElementById("quick-enabled") as HTMLInputElement)?.checked ?? false;
    void invoke<{ registered: boolean }>("agentos_quick_set",
      { enabled, shortcut: val("quick-shortcut") })
      .then((q) => done(enabled
        ? (q.registered ? "速问全局快捷键已开启并注册" : "速问已开启但注册未生效")
        : "速问全局快捷键已关闭")).catch(fail);
  }
  if (t.id === "quick-open") openQuickAsk();
  if (t.id === "replay-load" && selected) {
    void invoke<ReplayStep[]>("agentos_replay_timeline", { goalId: selected })
      .then((steps) => { replaySteps = steps; replayIdx = 0;
        return done(steps.length ? `回放已加载 ${steps.length} 步` : "该目标暂无事件"); })
      .catch(fail);
  }
  if (t.id === "replay-prev") {
    replayIdx = Math.max(0, replayIdx - 1); void refresh();
  }
  if (t.id === "replay-next") {
    replayIdx = Math.min(replaySteps.length - 1, replayIdx + 1); void refresh();
  }
  if (t.id === "replay-play") {
    if (replayTimer) { clearInterval(replayTimer); replayTimer = null; }
    else {
      replayTimer = setInterval(() => {
        if (replayIdx >= replaySteps.length - 1) {
          if (replayTimer) clearInterval(replayTimer);
          replayTimer = null;
        } else replayIdx += 1;
        const el = document.getElementById("agentos-panel");
        if (el) el.innerHTML = panelHtml();
      }, 900);
    }
    void refresh();
  }
});

// 迷你速问浮层（主窗内；全局快捷键 emit 或 Ctrl+Shift+Space 唤起）
function openQuickAsk(): void {
  document.getElementById("agentos-quick-overlay")?.remove();
  const overlay = document.createElement("div");
  overlay.id = "agentos-quick-overlay";
  overlay.style.cssText = "position:fixed;inset:0;background:rgba(0,0,0,.45);" +
    "z-index:9999;display:flex;align-items:flex-start;justify-content:center;padding-top:12vh";
  overlay.innerHTML = `<div style="background:var(--aos-bg,#111827);color:inherit;
    border:1px solid #374151;border-radius:12px;padding:16px;width:min(560px,92vw)">
    <h3 style="margin:0 0 8px">迷你速问</h3>
    <div class="aos-sub">快速建目标进总控；勾选立即派发则用账号池第一个启用账号走既有派发路径。</div>
    <input class="aos-input" id="quick-title" style="width:100%" placeholder="想问/想做的事，如：分析储能行业机会" />
    <div class="aos-row" style="margin-top:8px">
      <input class="aos-input" id="quick-budget" type="number" value="10" style="width:80px" title="预算（估算）" />
      <label class="aos-check"><input id="quick-dispatch" type="checkbox" /> 立即派发</label>
      <button class="aos-btn primary" id="quick-submit">建目标</button>
      <button class="aos-btn" id="quick-close">关闭（Esc）</button></div>
    <div class="aos-meta" id="quick-msg"></div></div>`;
  document.body.appendChild(overlay);
  const input = overlay.querySelector<HTMLInputElement>("#quick-title");
  input?.focus();
  const close = () => overlay.remove();
  overlay.addEventListener("click", (e) => { if (e.target === overlay) close(); });
  overlay.querySelector("#quick-close")?.addEventListener("click", close);
  const submit = async () => {
    const title = input?.value.trim() ?? "";
    const budget = Number(overlay.querySelector<HTMLInputElement>("#quick-budget")?.value) || 10;
    const dispatch = overlay.querySelector<HTMLInputElement>("#quick-dispatch")?.checked ?? false;
    const msg = overlay.querySelector("#quick-msg");
    try {
      const r = await invoke<{ goalId: string }>("agentos_quick_ask",
        { title, budgetLimit: budget });
      selected = r.goalId;
      if (dispatch) {
        const acc = pool.find((a) => a.enabled);
        if (!acc) throw new Error("目标已建，但账号池无启用账号，未派发");
        close();
        message = "速问目标已建，正在派发…";
        await dispatchGoal(r.goalId, acc.providerId, acc.accountUuid);
      } else {
        close();
        message = "速问目标已建（planned，待派发）";
      }
      await refresh();
    } catch (e) {
      if (msg) msg.textContent = String(e);
    }
  };
  overlay.querySelector("#quick-submit")?.addEventListener("click", () => void submit());
  input?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") void submit();
    if (e.key === "Escape") close();
  });
}
void listen("agentos-quick-ask", () => openQuickAsk()).catch(() => {});
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.code === "Space") {
    e.preventDefault();
    openQuickAsk();
  }
});


// 第六轮：A2A 双向 + AG-UI 事件流
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  if (t.id === "agentos-a2a-publish-on") {
    const enabled = (t as HTMLInputElement).checked;
    void invoke("agentos_a2a_publish_set", { enabled, token: "" })
      .then(() => { message = enabled
        ? "A2A 发布已开（确保生成 token 并启动本地监听）" : "A2A 发布已关";
        return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-a2a-token-gen") {
    void invoke<{ token: string | null }>("agentos_a2a_publish_set",
      { enabled: a2aPublish?.enabled ?? false, token: "__generate__" })
      .then(async (r) => {
        if (r.token) await navigator.clipboard.writeText(r.token).catch(() => {});
        a2aOut = r.token
          ? `A2A token（仅显示一次，已复制）：${r.token}` : "token 生成失败";
        message = "A2A token 已生成并复制（库中只存哈希）";
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-a2a-card-copy" && a2aPublish) {
    void navigator.clipboard.writeText(
      JSON.stringify(a2aPublish.card, null, 2)).catch(() => {});
    message = "Agent Card 已复制";
    void refresh();
  }
  if (t.id === "agentos-a2a-add") {
    void invoke("agentos_a2a_agent_add", { name: val("agentos-a2a-name"),
      url: val("agentos-a2a-url"), credentialRef: val("agentos-a2a-cred") })
      .then(() => { message = "远端 agent 已登记，点「发现卡片」拉取 skills";
        return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosA2aDiscover) {
    void invoke("agentos_a2a_agent_discover", { id: t.dataset.agentosA2aDiscover })
      .then(() => { message = "Agent Card 发现完成"; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosA2aPick) {
    a2aPick = t.dataset.agentosA2aPick;
    message = "已选为 A2A 发送目标";
    void refresh();
  }
  if (t.dataset.agentosA2aDel) {
    void invoke("agentos_a2a_agent_delete", { id: t.dataset.agentosA2aDel })
      .then(refresh).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-a2a-send") {
    const id = a2aPick || a2aAgents[0]?.id || "";
    if (!id) { message = "先登记远端 agent"; void refresh(); return; }
    void invoke<{ taskId: string; state: string; artifactText: string }>(
      "agentos_a2a_agent_send", { id, text: val("agentos-a2a-text"),
        template: val("agentos-a2a-template") })
      .then((r) => {
        a2aOut = `taskId=${r.taskId} state=${r.state}\n${r.artifactText}`;
        message = `A2A 任务已发送（${r.state}），taskId 已填入轮询框`;
        return refresh().then(() => {
          const el = document.getElementById("agentos-a2a-taskid") as
            HTMLInputElement | null;
          if (el) el.value = r.taskId;
        });
      }).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-a2a-poll") {
    const id = a2aPick || a2aAgents[0]?.id || "";
    if (!id) { message = "先登记远端 agent"; void refresh(); return; }
    void invoke<{ taskId: string; state: string; terminal: boolean;
      artifactText: string }>("agentos_a2a_task_poll",
      { id, taskId: val("agentos-a2a-taskid") })
      .then((r) => {
        a2aOut = `taskId=${r.taskId} state=${r.state}` +
          `${r.terminal ? "（终态）" : ""}\n${r.artifactText}`;
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-agui-preview" && selected) {
    void invoke<{ total: number; counts: Record<string, number>;
      events: Record<string, unknown>[] }>("agentos_agui_preview",
      { scope: "goal", ownerId: selected })
      .then((r) => {
        aguiOut = `共 ${r.total} 条事件：${Object.entries(r.counts)
          .map(([k, n]) => `${k}×${n}`).join(" · ")}\n` +
          r.events.map((e) => JSON.stringify(e)).join("\n");
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-agui-export" && selected) {
    void invoke<string>("agentos_agui_export",
      { scope: "goal", ownerId: selected })
      .then(async (jsonl) => {
        await navigator.clipboard.writeText(jsonl).catch(() => {});
        aguiOut = jsonl;
        message = `AG-UI 事件流已复制（${jsonl ? jsonl.split("\n").length : 0} 条 JSONL）`;
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
});

// 第六轮：评测集回归 + Skills 库
let skillBest = "";
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const area = (id: string) =>
    (document.getElementById(id) as HTMLTextAreaElement)?.value ?? "";
  if (t.id === "agentos-evalds-create") {
    void invoke<EvalDataset>("agentos_eval_dataset_create",
      { name: val("agentos-evalds-name"), description: val("agentos-evalds-desc") })
      .then((ds) => { evalPick = ds.id; message = "评测集已创建，添加条目后评分";
        return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosEvaldsPick) {
    evalPick = t.dataset.agentosEvaldsPick;
    void refresh();
  }
  if (t.dataset.agentosEvaldsDel) {
    void invoke("agentos_eval_dataset_delete", { id: t.dataset.agentosEvaldsDel })
      .then(refresh).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosEvalitemDel) {
    void invoke("agentos_eval_item_delete", { id: t.dataset.agentosEvalitemDel })
      .then(refresh).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-evalitem-add") {
    const datasetId = evalPick || evalDatasets[0]?.id || "";
    if (!datasetId) { message = "先创建评测集"; void refresh(); return; }
    void invoke("agentos_eval_item_add", { datasetId,
      input: val("agentos-evalitem-input"),
      expected: val("agentos-evalitem-expected"),
      assertionsJson: area("agentos-evalitem-assertions") })
      .then(() => { message = "评测条目已添加"; return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-eval-score") {
    const datasetId = evalPick || evalDatasets[0]?.id || "";
    if (!datasetId) { message = "先创建评测集"; void refresh(); return; }
    void invoke<{ label: string; passRate: number; avgScore: number;
      results: { input: string; score: number; allPassed: boolean;
        details: { type: string; ok: boolean; detail: string }[] }[] }>(
      "agentos_eval_dataset_score", { datasetId,
        label: val("agentos-eval-run-label"),
        outputsJson: area("agentos-eval-outputs") || "[]" })
      .then((r) => {
        evalOut = `「${r.label}」通过率 ${Math.round(r.passRate * 100)}%` +
          ` · 平均分 ${r.avgScore.toFixed(1)}\n` + r.results.map((x) =>
            `${x.allPassed ? "✓" : "✗"} ${x.input.slice(0, 40)} ${x.score.toFixed(0)}分` +
            `（${x.details.map((d) => `${d.ok ? "✓" : "✗"}${d.detail}`).join("；")}）`)
            .join("\n");
        message = "评测运行已保存，可在运行历史里对比回归";
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosEvaldsRuns) {
    const datasetId = t.dataset.agentosEvaldsRuns;
    void invoke<{ runId: string; label: string; passRate: number;
      avgScore: number; createdAtMs: number }[]>(
      "agentos_eval_dataset_runs", { datasetId })
      .then(async (runs) => {
        let text = runs.map((r) =>
          `${new Date(r.createdAtMs).toLocaleString()}「${r.label}」` +
          ` 通过率 ${Math.round(r.passRate * 100)}% 平均 ${r.avgScore.toFixed(1)}`)
          .join("\n") || "暂无运行（先评分一次）";
        if (runs.length >= 2) {
          const cmp = await invoke<{ regressions: number; improvements: number;
            rows: { input: string; baselineScore: number | null;
              candidateScore: number; verdict: string }[] }>(
            "agentos_eval_dataset_compare",
            { baselineRunId: runs[1].runId, candidateRunId: runs[0].runId })
            .catch(() => null);
          if (cmp) {
            text += `\n最近两次对比：回归 ${cmp.regressions} · 改善 ${cmp.improvements}\n` +
              cmp.rows.map((x) => `${x.verdict} ${String(x.input).slice(0, 40)}` +
                ` ${x.baselineScore ?? "-"} → ${x.candidateScore}`).join("\n");
          }
        }
        evalOut = text;
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-skill-import") {
    void invoke<SkillMeta>("agentos_skill_import",
      { markdown: area("agentos-skill-md") })
      .then((sk) => { message = `技能 ${sk.name} v${sk.version} 已导入`;
        return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosSkillView) {
    void invoke<{ name: string; version: number; body: string }>(
      "agentos_skill_get", { name: t.dataset.agentosSkillView })
      .then((sk) => { skillOut = `# ${sk.name} v${sk.version}\n\n${sk.body}`;
        return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosSkillExport) {
    void invoke<string>("agentos_skill_export",
      { name: t.dataset.agentosSkillExport })
      .then(async (md) => {
        await navigator.clipboard.writeText(md).catch(() => {});
        skillOut = md;
        message = "SKILL.md 已复制，可分享到其他 agent 工具";
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosSkillVersions) {
    const name = t.dataset.agentosSkillVersions;
    void invoke<{ version: number; bodyChars: number; createdAtMs: number }[]>(
      "agentos_skill_versions", { name })
      .then((vs) => {
        skillOut = vs.length
          ? vs.map((v) => `v${v.version} · ${v.bodyChars} 字 · ` +
              new Date(v.createdAtMs).toLocaleString()).join("\n") +
            "\n（回滚：下方填技能名+版本号点回滚）"
          : "暂无历史版本（同名再次导入后产生）";
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosSkillToggle) {
    const [name, on] = t.dataset.agentosSkillToggle.split(":");
    void invoke("agentos_skill_toggle", { name, enabled: on === "1" })
      .then(refresh).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.dataset.agentosSkillDel) {
    void invoke("agentos_skill_delete", { name: t.dataset.agentosSkillDel })
      .then(refresh).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-skill-match") {
    void invoke<{ name: string; description: string; score: number }[]>(
      "agentos_skill_match", { query: val("agentos-skill-query") })
      .then((hits) => {
        skillBest = hits[0]?.name ?? "";
        skillOut = hits.length
          ? hits.map((h) => `${h.name}（匹配 ${h.score}）${h.description}`)
              .join("\n")
          : "无匹配技能（description 与任务描述无关键词重叠）";
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
  if (t.id === "agentos-skill-apply" && selected) {
    if (!skillBest) { message = "先匹配技能再写入"; void refresh(); return; }
    void invoke<{ name: string; body: string }>("agentos_skill_get",
      { name: skillBest })
      .then(async (sk) => {
        goalVars["skill_context"] = `【技能 ${sk.name}】\n${sk.body}`;
        await invoke("agentos_goal_vars_set",
          { goalId: selected, vars: goalVars });
        message = `技能 ${sk.name} 全文已写入目标变量 {{skill_context}}，派发 prompt 引用即可注入`;
        return refresh();
      }).catch((e) => { message = String(e); void refresh(); });
  }
});

document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  if (t.id === "agentos-skill-rollback") {
    const name = (document.getElementById("agentos-skill-rollback-name") as
      HTMLInputElement)?.value.trim() ?? "";
    const version = Number((document.getElementById(
      "agentos-skill-rollback-version") as HTMLInputElement)?.value) || 0;
    void invoke<SkillMeta>("agentos_skill_rollback", { name, version })
      .then((sk) => { message = `技能 ${sk.name} 已回滚（现 v${sk.version}）`;
        return refresh(); })
      .catch((e) => { message = String(e); void refresh(); });
  }
});

// 第七轮卡片 handlers（timeout/反馈/作用域变量/Artifacts/OTel）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const sel = (id: string) =>
    (document.getElementById(id) as HTMLSelectElement)?.value ?? "";
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-to-save" && selected) {
    void invoke<TimeoutPolicy>("agentos_timeout_policy_set", {
      goalId: selected,
      policy: {
        runTimeoutSecs: Number(val("agentos-to-run")) || 0,
        idleTimeoutSecs: Number(val("agentos-to-idle")) || 0,
        onTimeout: sel("agentos-to-on") || "fail",
        compensationPrompt: val("agentos-to-comp"),
      },
    }).then((p) => {
      message = `超时策略已保存：run=${p.runTimeoutSecs}s idle=${p.idleTimeoutSecs}s onTimeout=${p.onTimeout}`;
      return refresh();
    }).catch(fail);
  }
  if (t.dataset.agentosToReport) {
    const [nodeId, reason] = t.dataset.agentosToReport.split(":");
    void invoke<{ action: string; compensationNodeId?: string }>(
      "agentos_node_timeout_report", { nodeId, reason, partialOutput: "" })
      .then((r) => {
        message = `超时已按策略处理：${r.action}` +
          (r.compensationNodeId ? "（补偿节点已生成，下轮派发接管）" : "");
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-fb-submit" && selected) {
    void invoke<{ outcome: string; confidence: number; action: string;
      lesson: string }>("agentos_feedback_submit", {
      goalId: selected,
      nodeId: sel("agentos-fb-node"),
      text: (document.getElementById("agentos-fb-text") as HTMLTextAreaElement)
        ?.value ?? "",
      outcome: sel("agentos-fb-outcome"),
      learn: (document.getElementById("agentos-fb-learn") as HTMLInputElement)
        ?.checked ?? false,
    }).then((r) => {
      feedbackOut = `归一 outcome=${r.outcome}（置信 ${r.confidence.toFixed(2)}）` +
        ` → ${r.action}` + (r.lesson ? `\n教训已入长期记忆：${r.lesson}` : "");
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-sv-set") {
    void invoke<{ scope: string; name: string; deleted: boolean }>(
      "agentos_scoped_var_set",
      { goalId: selected, key: val("agentos-sv-key"),
        value: val("agentos-sv-value") })
      .then((r) => {
        message = r.deleted ? `变量 ${r.scope}:${r.name} 已删除`
          : `变量 ${r.scope}:${r.name} 已写入（派发 {{${r.scope === "session" ? r.name : `${r.scope}:${r.name}`}}} 引用）`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-sv-clear-temp" && selected) {
    void invoke<number>("agentos_scoped_vars_clear_temp", { goalId: selected })
      .then((n) => { message = `已清空 ${n} 个 temp: 临时变量`; return refresh(); })
      .catch(fail);
  }
  if (t.dataset.agentosArtVersions && selected) {
    const [nodeId, name] = t.dataset.agentosArtVersions.split(":");
    void invoke<{ version: number; note: string; chars: number;
      createdAtMs: number }[]>("agentos_artifact_versions",
      { goalId: selected, nodeId, name })
      .then((vs) => {
        artifactOut = vs.map((v) =>
          `v${v.version} · ${v.chars} 字 · ${v.note || "无备注"} · ` +
          new Date(v.createdAtMs).toLocaleString()).join("\n") +
          "\n（回滚：下方选节点、填名称与版本号点回滚）";
        return refresh();
      }).catch(fail);
  }
  if (t.dataset.agentosArtDiff && selected) {
    const [nodeId, name] = t.dataset.agentosArtDiff.split(":");
    const group = artifactGroups.find(
      (a) => a.nodeId === nodeId && a.name === name);
    if (!group || group.versions < 2) {
      artifactOut = "该产物只有一个版本，无可对比";
      void refresh();
      return;
    }
    void invoke<{ added: number; removed: number; addedLines: string[];
      removedLines: string[] }>("agentos_artifact_diff", {
      goalId: selected, nodeId, name,
      fromVersion: group.latestVersion - 1, toVersion: group.latestVersion,
    }).then((d) => {
      artifactOut = `v${group.latestVersion - 1} → v${group.latestVersion}：` +
        `+${d.added} 行 / -${d.removed} 行\n` +
        d.addedLines.map((l) => `+ ${l}`).join("\n") +
        (d.removedLines.length
          ? `\n${d.removedLines.map((l) => `- ${l}`).join("\n")}` : "");
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-art-save" && selected) {
    void invoke<{ version: number }>("agentos_artifact_save", {
      goalId: selected, nodeId: sel("agentos-art-node"),
      name: val("agentos-art-name") || "output",
      content: (document.getElementById("agentos-art-content") as
        HTMLTextAreaElement)?.value ?? "",
      note: val("agentos-art-note"),
    }).then((r) => {
      message = `产物新版本 v${r.version} 已保存`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-art-rollback" && selected) {
    void invoke<{ version: number }>("agentos_artifact_rollback", {
      goalId: selected, nodeId: sel("agentos-art-node"),
      name: val("agentos-art-name") || "output",
      version: Number(val("agentos-art-rollback-version")) || 0,
    }).then((r) => {
      message = `已回滚（生成新版本 v${r.version}，历史保留）`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-otel-export" && selected) {
    void invoke<{ traceId: string; spanCount: number; payload: unknown }>(
      "agentos_otel_export", { scope: "goal", ownerId: selected })
      .then(async (r) => {
        const text = JSON.stringify(r.payload, null, 2);
        await navigator.clipboard.writeText(text).catch(() => {});
        otelOut = `traceId=${r.traceId} · ${r.spanCount} spans（已复制）\n${text}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-otel-push" && selected) {
    void invoke<{ endpoint: string; spanCount: number; detail: string }>(
      "agentos_otel_push", {
        scope: "goal", ownerId: selected,
        endpoint: val("agentos-otel-endpoint"),
        credentialRef: val("agentos-otel-cred"),
      }).then((r) => {
        otelOut = `已推送 ${r.spanCount} spans → ${r.endpoint}（${r.detail}）`;
        return refresh();
      }).catch(fail);
  }
});

// 第八轮卡片 handlers（压缩/elicitation/Handoff/图大纲/claim-check）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const sel = (id: string) =>
    (document.getElementById(id) as HTMLSelectElement)?.value ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-cp-save" && selected) {
    void invoke<CompactionPolicy>("agentos_compaction_policy_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-cp-enabled"),
        maxChars: Number(val("agentos-cp-max")) || 6000,
        keepRecent: Number(val("agentos-cp-keep")) || 0 },
    }).then((p) => {
      message = `压缩策略已保存：enabled=${p.enabled} 预算=${p.maxChars}字 保留最近=${p.keepRecent}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-cp-run" && selected) {
    void invoke<{ context: string; originalChars: number; contextChars: number;
      foldedNodes: number; keptNodes: number }>(
      "agentos_compaction_run", { goalId: selected })
      .then((r) => {
        compactionOut = `折叠 ${r.foldedNodes} 节点 + 保留最近 ${r.keptNodes}，` +
          `${r.originalChars} → ${r.contextChars} 字\n\n${r.context}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-cp-history" && selected) {
    void invoke<{ originalChars: number; contextChars: number;
      foldedNodes: number; createdAtMs: number }[]>(
      "agentos_compaction_list", { goalId: selected })
      .then((rows) => {
        compactionOut = rows.length ? rows.map((r) =>
          `${new Date(r.createdAtMs).toLocaleString()} 折叠 ${r.foldedNodes} 节点 ` +
          `${r.originalChars} → ${r.contextChars} 字`).join("\n")
          : "暂无压缩快照（点立即压缩生成）";
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-el-capability") {
    void invoke<unknown>("agentos_elicitation_capability")
      .then(async (cap) => {
        elicitationOut = `出站 elicitation 能力声明（每次 tools/call 在 _meta 声明）：\n` +
          JSON.stringify(cap, null, 2);
        await navigator.clipboard.writeText(elicitationOut).catch(() => {});
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-el-call") {
    void invoke<{ status: string; text?: string; round: number }>(
      "agentos_elicitation_call", {
        serverId: sel("agentos-el-server"), tool: val("agentos-el-tool"),
        argumentsJson: val("agentos-el-args") || "{}", timeoutSecs: 60,
      }).then((r) => {
        elicitationOut = r.status === "input_required"
          ? "server 要求补参（input_required），请在下方待补参卡片填写后重试"
          : `调用完成（第 ${r.round} 轮）：\n${r.text ?? ""}`;
        return refresh();
      }).catch(fail);
  }
  if (t.dataset.agentosElSubmit) {
    const id = t.dataset.agentosElSubmit;
    const answers: Record<string, Record<string, unknown>> = {};
    document.querySelectorAll<HTMLInputElement | HTMLSelectElement>(
      `[data-elicit-field^="${id}:"]`).forEach((el) => {
        const [, key, field] = (el.dataset.elicitField ?? "").split(":");
        answers[key] = answers[key] ?? {};
        answers[key][field] = el instanceof HTMLInputElement
          && el.type === "checkbox" ? el.checked : el.value;
      });
    void invoke<{ status: string; text?: string; round: number }>(
      "agentos_elicitation_submit", {
        id, answersJson: JSON.stringify(answers),
        action: "accept", timeoutSecs: 60,
      }).then((r) => {
        elicitationOut = r.status === "input_required"
          ? `第 ${r.round} 轮仍需补参，见新待补参卡片`
          : `补参重试完成（第 ${r.round} 轮）：\n${r.text ?? ""}`;
        return refresh();
      }).catch(fail);
  }
  if (t.dataset.agentosElDecline) {
    void invoke<{ status: string; text?: string }>(
      "agentos_elicitation_decline",
      { id: t.dataset.agentosElDecline, timeoutSecs: 60 })
      .then((r) => {
        elicitationOut = `已拒绝并通知 server：${r.text ?? r.status}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-hf-save" && selected) {
    void invoke<HandoffPolicy>("agentos_handoff_policy_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-hf-enabled"),
        mode: sel("agentos-hf-mode") || "summary_only",
        recentN: Number(val("agentos-hf-recent")) || 3,
        maxCharsPerNode: Number(val("agentos-hf-max")) || 2000,
        includeMetadata: checked("agentos-hf-meta") },
    }).then((p) => {
      message = `Handoff 策略已保存：enabled=${p.enabled} mode=${p.mode}`;
      return refresh();
    }).catch(fail);
  }
  if ((t.id === "agentos-hf-preview" || t.id === "agentos-hf-apply") && selected) {
    const cmd = t.id === "agentos-hf-apply"
      ? "agentos_handoff_apply" : "agentos_handoff_preview";
    void invoke<{ text: string; includedNodes: number;
      originalChars: number; filteredChars: number }>(cmd,
      { goalId: selected, nodeId: sel("agentos-hf-node") })
      .then((r) => {
        handoffOut = `${r.includedNodes} 节点 ${r.originalChars} → ` +
          `${r.filteredChars} 字` +
          (cmd === "agentos_handoff_apply" ? "（已写入 {{handoff_context}}）" : "") +
          `\n\n${r.text}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-graph-outline" || t.id === "agentos-graph-apply") {
    const scope = sel("agentos-graph-scope") || "goal";
    const ownerId = scope === "canvas" ? sel("agentos-graph-canvas") : selected;
    if (!ownerId) { message = "先选择目标/画布项目"; void refresh(); return; }
    void invoke<{ outline: string; nodeCount: number }>(
      "agentos_graph_outline", { scope, ownerId })
      .then(async (r) => {
        graphOut = r.outline;
        await navigator.clipboard.writeText(r.outline).catch(() => {});
        if (t.id === "agentos-graph-apply" && selected) {
          goalVars["graph_outline"] = r.outline;
          await invoke("agentos_goal_vars_set",
            { goalId: selected, vars: goalVars });
          message = `大纲（${r.nodeCount} 节点）已复制并写入 {{graph_outline}}`;
        } else {
          message = `大纲已生成并复制（${r.nodeCount} 节点）`;
        }
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-graph-search") {
    void invoke<{ scope: string; ownerTitle: string; title: string;
      kind: string; status: string; score: number; snippet: string }[]>(
      "agentos_graph_search",
      { query: val("agentos-graph-query"), scope: "all", limit: 50 })
      .then((hits) => {
        graphOut = hits.length ? hits.map((h) =>
          `[${h.scope}] ${h.ownerTitle} / ${h.title}（${h.kind} · ${h.status} · 分 ${h.score}）` +
          (h.snippet ? `\n  ${h.snippet}` : "")).join("\n")
          : "无命中节点";
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-cc-policy-save") {
    void invoke<{ thresholdChars: number }>("agentos_claim_check_policy_set",
      { policy: { thresholdChars: Number(val("agentos-cc-threshold")) || 20000 } })
      .then((p) => {
        message = `claim-check 阈值已保存：${p.thresholdChars} 字`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-cc-externalize" && selected) {
    void invoke<ClaimCheck>("agentos_claim_check_externalize_node",
      { nodeId: sel("agentos-cc-node"), force: checked("agentos-cc-force") })
      .then((c) => {
        claimOut = `节点产物已外置（${c.chars} 字）：\n${c.reference}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-cc-store") {
    void invoke<ClaimCheck>("agentos_claim_check_store", {
      name: val("agentos-cc-name"),
      content: (document.getElementById("agentos-cc-content") as
        HTMLTextAreaElement)?.value ?? "",
      force: checked("agentos-cc-force"),
    }).then((c) => {
      claimOut = `已外置（${c.chars} 字）：\n${c.reference}`;
      return refresh();
    }).catch(fail);
  }
  if (t.dataset.agentosCcResolve) {
    void invoke<{ claim: ClaimCheck; content: string }>(
      "agentos_claim_check_resolve", { idOrRef: t.dataset.agentosCcResolve })
      .then((r) => {
        claimOut = `「${r.claim.name}」${r.claim.chars} 字（哈希校验通过）：\n${r.content}`;
        return refresh();
      }).catch(fail);
  }
  if (t.dataset.agentosCcRestore) {
    void invoke<ClaimCheck>("agentos_claim_check_restore",
      { id: t.dataset.agentosCcRestore })
      .then((c) => {
        message = `「${c.name}」已恢复写回节点产物`;
        return refresh();
      }).catch(fail);
  }
  if (t.dataset.agentosCcDel) {
    void invoke("agentos_claim_check_delete",
      { id: t.dataset.agentosCcDel, force: checked("agentos-cc-force") })
      .then(() => { message = "外置记录已删除"; return refresh(); })
      .catch(fail);
  }
});

// 第九轮卡片 handlers（PII/工具搜索/审批门+幂等）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const sel = (id: string) =>
    (document.getElementById(id) as HTMLSelectElement)?.value ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-pii-save" && selected) {
    void invoke<PiiPolicy>("agentos_pii_policy_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-pii-enabled"),
        strategy: sel("agentos-pii-strategy") || "redact",
        types: ["email", "phone", "credit_card", "ip", "mac", "api_key", "cn_id"],
        applyInput: checked("agentos-pii-input"),
        applyOutput: checked("agentos-pii-output") },
    }).then((p) => {
      message = `PII 策略已保存：enabled=${p.enabled} strategy=${p.strategy}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-pii-scan") {
    void invoke<{ output: string; total: number;
      findings: { type: string; count: number; samples: string[] }[] }>(
      "agentos_pii_scan", {
        text: (document.getElementById("agentos-pii-text") as
          HTMLTextAreaElement)?.value ?? "",
        strategy: sel("agentos-pii-strategy") || "redact",
      }).then((r) => {
        piiOut = `命中 ${r.total} 处` +
          (r.findings.length ? "：" + r.findings.map((f) =>
            `${f.type}×${f.count}（${f.samples.join(", ")}）`).join("、") : "") +
          `\n处理后：${r.output}`;
        return refresh();
      }).catch((e) => { piiOut = String(e); void refresh(); });
  }
  if (t.id === "agentos-ts-search" || t.id === "agentos-ts-catalog") {
    const call = t.id === "agentos-ts-catalog"
      ? invoke<ToolEntry[]>("agentos_tool_catalog")
      : invoke<ToolEntry[]>("agentos_tool_search",
          { query: val("agentos-ts-query"), limit: 20 });
    void call.then((hits) => {
      toolHits = hits;
      toolSearchOut = hits.length
        ? `命中 ${hits.length} 个工具，勾选后写入 {{tool_context}}`
        : "无命中工具（换关键词或先登记 MCP server / 导入 Skill）";
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-ts-save" && selected) {
    const picked = Array.from(
      document.querySelectorAll<HTMLInputElement>("[data-tool-pick]:checked"))
      .map((el) => el.dataset.toolPick ?? "").filter(Boolean);
    void invoke<{ selected: number; catalogTotal: number; context: string }>(
      "agentos_tool_deferred_set", { goalId: selected, toolIds: picked })
      .then((r) => {
        toolSelected = picked;
        toolSearchOut = `已加载 ${r.selected} / 目录 ${r.catalogTotal} 个工具` +
          `（其余延迟发现）\n${r.context}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-ag-create") {
    void invoke<ApprovalGate>("agentos_approval_gate_create", {
      goalId: selected, title: val("agentos-ag-title"),
      planText: val("agentos-ag-plan"),
      ttlMinutes: Number(val("agentos-ag-ttl")) || 60,
      escalateTo: val("agentos-ag-escalate"),
    }).then((g) => {
      approvalOut = `审批门「${g.title}」已创建，计划哈希 ${g.planHash.slice(0, 12)}…，` +
        `到期 ${new Date(g.expiresAtMs).toLocaleString()}（超时不自动批准）`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-ag-sweep") {
    void invoke<{ expired: number; escalated: number }>(
      "agentos_approval_gate_sweep")
      .then((r) => {
        approvalOut = `扫描完成：过期 ${r.expired} 个（已标 expired，未批准）、` +
          `升级 ${r.escalated} 个`;
        return refresh();
      }).catch(fail);
  }
  if (t.dataset.agentosAgDecide) {
    const [id, decision] = t.dataset.agentosAgDecide.split(":");
    void invoke<ApprovalGate>("agentos_approval_gate_decide", {
      id, decision, decidedBy: "mary", currentPlanText: "",
    }).then((g) => {
      approvalOut = `「${g.title}」已${g.status === "approved" ? "批准" : "拒绝"}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-idem-claim") {
    void invoke<{ key: string; claimed: boolean; result: string;
      note?: string }>("agentos_idempotency_claim", {
        scope: val("agentos-idem-scope"), action: val("agentos-idem-action"),
      }).then(async (r) => {
        if (r.claimed) {
          await invoke("agentos_idempotency_complete",
            { key: r.key, resultText: "已执行（界面演示认领）" });
          approvalOut = `幂等键 ${r.key} 首次认领成功，已记录执行结果；` +
            "再次认领同一动作将返回既有结果、不重复执行";
        } else {
          approvalOut = `幂等键 ${r.key} 已存在：${r.note ?? ""}既有结果：${r.result}`;
        }
        return refresh();
      }).catch(fail);
  }
});

// 第十轮卡片 handlers（Magentic/GroupChat/Rubric/Spec/决策/信息流/Todo/闸口）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const area = (id: string) =>
    (document.getElementById(id) as HTMLTextAreaElement)?.value ?? "";
  const sel = (id: string) =>
    (document.getElementById(id) as HTMLSelectElement)?.value ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const csv = (id: string) => val(id).split(/[,，、]/)
    .map((x) => x.trim()).filter(Boolean);

  if (t.id === "agentos-mag-policy-save" || t.id === "agentos-mag-reset") {
    void invoke<MagenticState>("agentos_magentic_policy_set", {
      goalId: selected, reset: t.id === "agentos-mag-reset",
      policy: { enabled: checked("agentos-mag-enabled"),
        maxRounds: num("agentos-mag-rounds", 20),
        maxStalls: num("agentos-mag-stalls", 3),
        maxResets: num("agentos-mag-resets", 2) },
    }).then((st) => {
      magenticOut = `Magentic 策略已保存：enabled=${st.policy.enabled} ` +
        `rounds<=${st.policy.maxRounds} stalls<=${st.policy.maxStalls} ` +
        `resets<=${st.policy.maxResets}，状态 ${st.status}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-mag-ledger-save") {
    void invoke<MagenticState>("agentos_magentic_task_ledger_set", {
      goalId: selected,
      ledger: { facts: val("agentos-mag-facts"), plan: val("agentos-mag-plan"),
        guesses: val("agentos-mag-guesses") },
    }).then((st) => {
      magenticOut = `task ledger 已保存（计划状态 ${st.planStatus}` +
        "；已签核计划被改动会自动回 draft 需重新签核）";
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-mag-record") {
    void invoke<{ action: string; note: string; state: MagenticState }>(
      "agentos_magentic_record", {
        goalId: selected, speaker: val("agentos-mag-speaker") || "成员",
        summary: val("agentos-mag-summary"),
        progressMade: checked("agentos-mag-progress"),
        satisfied: checked("agentos-mag-satisfied"),
        nextSpeaker: val("agentos-mag-next"),
      }).then((r) => {
        magenticOut = `progress ledger：第 ${r.state.rounds} 轮 → ${r.action}。${r.note}` +
          `（停滞 ${r.state.stalls}，replan ${r.state.resets}）`;
        return refresh();
      }).catch(fail);
  }
  const magReview = (id: string, action: string) => {
    if (t.id !== id) return;
    void invoke<MagenticState>("agentos_magentic_plan_review",
      { goalId: selected, action })
      .then((st) => {
        magenticOut = `plan review ${action} → 计划状态 ${st.planStatus}` +
          (st.planGateId ? `（审批门 ${st.planGateId.slice(0, 8)}…，` +
            "在耐久审批门卡片批准后点签核通过）" : "");
        return refresh();
      }).catch((e) => { magenticOut = String(e); void refresh(); });
  };
  magReview("agentos-mag-submit", "submit");
  magReview("agentos-mag-approve", "approve");
  magReview("agentos-mag-reject", "reject");

  if (t.id === "agentos-gc-save") {
    void invoke<GroupChatPolicy>("agentos_groupchat_policy_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-gc-enabled"),
        mode: sel("agentos-gc-mode") || "round_robin",
        maxRounds: num("agentos-gc-maxrounds", 12),
        members: area("agentos-gc-members").split("\n")
          .map((x) => x.trim()).filter(Boolean),
        terminationKeyword: val("agentos-gc-term") },
    }).then((p) => {
      groupchatOut = `Group Chat 策略已保存：mode=${p.mode} ` +
        `maxRounds=${p.maxRounds} 成员 ${p.members.length} 位`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-gc-next") {
    void invoke<{ action: string; speaker: string; reason: string }>(
      "agentos_groupchat_next_speaker", {
        goalId: selected, lastSpeaker: val("agentos-gc-last-speaker"),
        lastText: val("agentos-gc-last-text"),
        round: num("agentos-gc-round", 1),
      }).then((r) => {
        groupchatOut = r.action === "terminate"
          ? `终止讨论：${r.reason}`
          : `下一发言者：${r.speaker}（${r.reason}）`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-gc-transcript") {
    void invoke<{ transcript: string; roundsUsed: number;
      maxRounds: number; exhausted: boolean }>(
      "agentos_groupchat_transcript", { goalId: selected })
      .then((r) => {
        groupchatOut = `共享会话历史（已用 ${r.roundsUsed}/${r.maxRounds} 轮` +
          `${r.exhausted ? "，已达硬上限" : ""}）：\n${r.transcript || "（暂无已完成发言）"}`;
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-rub-save") {
    const dimensions = area("agentos-rub-dims").split("\n")
      .map((x) => x.trim()).filter(Boolean).map((line) => {
        const [name, weight, keywords, minLen] = line.split("|");
        return { name: (name ?? "").trim(),
          weight: Number(weight) || 1,
          keywords: (keywords ?? "").split(/[,，、]/)
            .map((k) => k.trim()).filter(Boolean),
          minLen: Number(minLen) || 0 };
      });
    void invoke<RubricPolicy>("agentos_rubric_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-rub-enabled"),
        passLine: num("agentos-rub-passline", 70),
        maxIterations: num("agentos-rub-maxiter", 3), dimensions },
    }).then((p) => {
      rubricOut = `量规已保存：enabled=${p.enabled} 及格线 ${p.passLine} ` +
        `迭代上限 ${p.maxIterations} 维度 ${p.dimensions.length} 个`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-rub-eval") {
    void invoke<{ total: number; action: string; iteration: number;
      dimensions: { name: string; score: number; missing: string[] }[];
      feedback: string }>("agentos_rubric_evaluate", {
        goalId: selected, nodeId: "", text: area("agentos-rub-text"),
      }).then((r) => {
        rubricOut = `总分 ${r.total} → ${r.action}（试评第 ${r.iteration} 次）\n` +
          r.dimensions.map((d) => `- ${d.name} ${d.score} 分` +
            (d.missing.length ? `，缺 ${d.missing.join("、")}` : "")).join("\n") +
          (r.feedback ? `\n返工反馈：\n${r.feedback}` : "");
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-rub-history") {
    void invoke<{ iteration: number; total: number; action: string;
      createdAtMs: number }[]>("agentos_rubric_history",
      { goalId: selected })
      .then((rows) => {
        rubricOut = rows.length ? rows.map((r) =>
          `${new Date(r.createdAtMs).toLocaleString()} 第 ${r.iteration} 轮 ` +
          `${r.total} 分 → ${r.action}`).join("\n") : "暂无评分记录";
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-spec-save") {
    void invoke<SpecAnchor>("agentos_spec_anchor_set", {
      goalId: selected, text: area("agentos-spec-text"),
      enabled: checked("agentos-spec-enabled"),
      requireApproval: checked("agentos-spec-approval"),
    }).then((a) => {
      specOut = a.pendingGateId
        ? `锚点变更已送审批（审批门 ${a.pendingGateId.slice(0, 8)}…），` +
          `批准前 v${a.version} 继续生效；批准后点「应用已批准变更」`
        : `规格锚点已保存 v${a.version}（enabled=${a.enabled}），每轮派发重注入`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-spec-apply") {
    void invoke<SpecAnchor>("agentos_spec_anchor_apply", { goalId: selected })
      .then((a) => {
        specOut = `规格锚点已应用 v${a.version}：${a.text.slice(0, 160)}`;
        return refresh();
      }).catch((e) => { specOut = String(e); void refresh(); });
  }

  if (t.id === "agentos-dec-save") {
    void invoke<DecisionPolicy>("agentos_decision_policy_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-dec-enabled"),
        requiredKeywords: csv("agentos-dec-required"),
        forbiddenKeywords: csv("agentos-dec-forbidden"),
        minLen: num("agentos-dec-minlen", 0),
        needJson: checked("agentos-dec-json"),
        confidenceField: "confidence",
        passConfidence: Number(val("agentos-dec-pass")) || 0.7,
        escalateConfidence: Number(val("agentos-dec-escalate")) || 0.4 },
    }).then((p) => {
      decisionOut = `决策策略已保存：enabled=${p.enabled} ` +
        `通过线 ${p.passConfidence} 升级线 ${p.escalateConfidence}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-dec-route") {
    void invoke<{ route: string; confidence: number | null;
      reasons: string[]; gateId: string }>("agentos_decision_route", {
        goalId: selected, nodeId: "", text: area("agentos-dec-text"),
      }).then((r) => {
        decisionOut = `路由 → ${r.route}` +
          `（置信度 ${r.confidence ?? "未提供"}）：${r.reasons.join("；")}` +
          (r.gateId ? `；已建升级审批门 ${r.gateId.slice(0, 8)}…` : "");
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-flow-save") {
    void invoke<{ enabled: boolean; maxSensitivity: string; action: string }>(
      "agentos_flow_policy_set", {
        goalId: selected,
        policy: { enabled: checked("agentos-flow-enabled"),
          maxSensitivity: sel("agentos-flow-max") || "internal",
          action: sel("agentos-flow-action") || "redact" },
      }).then((p) => {
        flowOut = `信息流策略已保存：enabled=${p.enabled} ` +
          `上限 ${p.maxSensitivity} 超限动作 ${p.action}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-flow-tag") {
    void invoke<FlowLabel>("agentos_flow_label_tag", {
      goalId: selected, source: val("agentos-flow-source") || "手动",
      origin: sel("agentos-flow-origin") || "tool",
      text: val("agentos-flow-text"), declared: "",
    }).then((l) => {
      flowOut = `已打标签：${l.source}（${l.origin}）→ ${l.sensitivity}` +
        `\n脱敏预览：${l.preview}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-flow-check") {
    void invoke<{ decision: string; sensitivity: string; output: string;
      note: string }>("agentos_flow_check", {
        goalId: selected, text: val("agentos-flow-text"),
      }).then((r) => {
        flowOut = `下游检查 → ${r.decision}（等级 ${r.sensitivity}）：${r.note}` +
          (r.output ? `\n放行文本：${r.output.slice(0, 500)}` : "");
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-todo-add") {
    void invoke<typeof todoState>("agentos_todo_add",
      { goalId: selected, text: area("agentos-todo-text") })
      .then((st) => {
        message = `Todo 已更新：${st?.done}/${st?.total}（${st?.percent}%）`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-todo-sync") {
    void invoke<typeof todoState>("agentos_todo_sync_nodes",
      { goalId: selected })
      .then((st) => {
        message = `已从任务图同步 Todo：${st?.done}/${st?.total}（${st?.percent}%）`;
        return refresh();
      }).catch(fail);
  }
  if (t.dataset.agentosTodoToggle) {
    const box = t as HTMLInputElement;
    void invoke("agentos_todo_toggle",
      { id: t.dataset.agentosTodoToggle, done: box.checked })
      .then(refresh).catch(fail);
  }

  if (t.id === "agentos-dg-save") {
    void invoke<{ enabled: boolean; kinds: string[]; ttlMinutes: number }>(
      "agentos_dispatch_gate_set", {
        goalId: selected,
        policy: { enabled: checked("agentos-dg-enabled"),
          kinds: csv("agentos-dg-kinds"),
          ttlMinutes: num("agentos-dg-ttl", 1440) },
      }).then((p) => {
        approvalOut = `派发闸口已保存：enabled=${p.enabled} ` +
          `类型 ${p.kinds.join("/")} 有效期 ${p.ttlMinutes} 分钟` +
          (p.enabled ? "；下次派发将先建审批门拦截，批准后重新派发" : "");
        return refresh();
      }).catch(fail);
  }
});

// 第十一轮卡片 handlers（Watchdog/预算/路由/选工具/检查点/verifier/
// 注入防护/实验/钩子）
let cpDiffFrom = "";
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const area = (id: string) =>
    (document.getElementById(id) as HTMLTextAreaElement)?.value ?? "";
  const sel = (id: string) =>
    (document.getElementById(id) as HTMLSelectElement)?.value ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const csv = (id: string) => val(id).split(/[,，、]/)
    .map((x) => x.trim()).filter(Boolean);

  if (t.id === "agentos-wd-save") {
    void invoke<WatchdogState>("agentos_watchdog_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-wd-enabled"),
        stallMinutes: num("agentos-wd-stall", 30),
        maxFailed: num("agentos-wd-maxfailed", 2),
        cooldownMinutes: num("agentos-wd-cooldown", 30),
        action: sel("agentos-wd-action") || "alert",
        driftTerms: csv("agentos-wd-drift") },
    }).then((st) => {
      watchdogOut = `Watchdog 已保存：enabled=${st.policy.enabled} ` +
        `停滞 ${st.policy.stallMinutes} 分钟 失败上限 ${st.policy.maxFailed} ` +
        `动作 ${st.policy.action}（派发每轮自动检查）`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-wd-check") {
    void invoke<{ findings: { severity: string; detail: string }[];
      created: number; suppressed: number; actionTaken: string;
      unfinished: number; failed: number }>("agentos_watchdog_check",
      { goalId: selected }).then((r) => {
      watchdogOut = r.findings.length
        ? `发现 ${r.findings.length} 项（新建告警 ${r.created}、冷却抑制 ` +
          `${r.suppressed}）→ ${r.actionTaken}：\n` +
          r.findings.map((f) => `- [${f.severity}] ${f.detail}`).join("\n")
        : `无异常（未完成 ${r.unfinished}、失败 ${r.failed}）`;
      return refresh();
    }).catch(fail);
  }
  if (t.dataset.agentosWdAck) {
    void invoke("agentos_watchdog_ack",
      { goalId: selected, alertId: t.dataset.agentosWdAck })
      .then(refresh).catch(fail);
  }

  if (t.id === "agentos-tb-save") {
    void invoke<TokenBudgetState>("agentos_token_budget_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-tb-enabled"),
        perNodeTokenLimit: num("agentos-tb-node", 0),
        goalTokenLimit: num("agentos-tb-goal", 0),
        costPer1kTokens: num("agentos-tb-price", 0),
        goalCostLimit: num("agentos-tb-cost", 0),
        cacheEnabled: checked("agentos-tb-cache"),
        cachePrefixChars: num("agentos-tb-prefix", 500) },
    }).then((st) => {
      tokenBudgetOut = `硬预算已保存：enabled=${st.policy.enabled} ` +
        `节点上限 ${st.policy.perNodeTokenLimit} 目标上限 ` +
        `${st.policy.goalTokenLimit} 成本上限 ${st.policy.goalCostLimit}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-tb-check") {
    void invoke<{ allowed: boolean; promptTokens: number;
      cacheHit: boolean; savedTokens: number; note: string }>(
      "agentos_token_budget_check",
      { goalId: selected, nodeId: "", prompt: val("agentos-tb-test") })
      .then((r) => {
        tokenBudgetOut = `估算 ${r.promptTokens} token · 缓存` +
          `${r.cacheHit ? `命中（估算节省 ${r.savedTokens}）` : "未命中"} · ` +
          `${r.allowed ? "放行" : "熔断拦截"}：${r.note}`;
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-rt-save") {
    const tiers = area("agentos-rt-tiers").split("\n")
      .map((x) => x.trim()).filter(Boolean).map((line) => {
        const [name, providerId, accountUuid, maxRisk] =
          line.split("|").map((x) => x.trim());
        return { name: name ?? "", providerId: providerId ?? "",
          accountUuid: accountUuid ?? "", maxRisk: maxRisk || "low" };
      });
    void invoke<RouterState>("agentos_router_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-rt-enabled"),
        autoGateHighRisk: checked("agentos-rt-autogate"), tiers,
        highKeywords: csv("agentos-rt-high"),
        mediumKeywords: csv("agentos-rt-medium") },
    }).then((st) => {
      routerOut = `ModelRouter 已保存：enabled=${st.policy.enabled} ` +
        `档位 ${st.policy.tiers.length} 个 高风险自动门=` +
        `${st.policy.autoGateHighRisk}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-rt-classify") {
    void invoke<{ risk: string; score: number; reasons: string[];
      tier: string; allowed: boolean; note: string }>(
      "agentos_router_classify",
      { goalId: selected, nodeId: "", text: val("agentos-rt-test"),
        kind: "task" }).then((r) => {
      routerOut = `风险 ${r.risk}（${r.score} 分：${r.reasons.join("；")}）` +
        `→ ${r.tier || "账号池"} 放行=${r.allowed}。${r.note}` +
        "（试分类无节点，高风险会建审批门）";
      return refresh();
    }).catch(fail);
  }

  if (t.id === "agentos-ts-save") {
    void invoke<{ enabled: boolean; mode: string; maxTools: number }>(
      "agentos_tool_selector_set", {
        goalId: selected,
        policy: { enabled: checked("agentos-ts-enabled"),
          mode: sel("agentos-ts-mode") || "account",
          maxTools: num("agentos-ts-max", 5) },
      }).then((p) => {
        selectorOut = `LLMToolSelector 已保存：enabled=${p.enabled} ` +
          `mode=${p.mode} maxTools=${p.maxTools}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-ts-prompt") {
    void invoke<{ prompt: string; catalogTotal: number }>(
      "agentos_tool_selector_prompt",
      { goalId: selected, task: val("agentos-ts-task") }).then((r) => {
      selectorOut = `选择 prompt（目录 ${r.catalogTotal} 个工具，` +
        `发给账号后把回复粘贴到下方应用）：\n${r.prompt}`;
      return refresh();
    }).catch(fail);
  }
  const selectorApply = (reply: string) => {
    void invoke<{ selected: string[]; source: string;
      catalogTotal: number; context: string }>(
      "agentos_tool_selector_apply",
      { goalId: selected, task: val("agentos-ts-task"), reply })
      .then((r) => {
        selectorOut = `来源 ${r.source}，选中 ${r.selected.length}/` +
          `${r.catalogTotal}：${r.selected.join("、") || "（无）"}\n${r.context}`;
        return refresh();
      }).catch(fail);
  };
  if (t.id === "agentos-ts-fallback") selectorApply("");
  if (t.id === "agentos-ts-apply") selectorApply(area("agentos-ts-reply"));

  if (t.id === "agentos-cp-create") {
    void invoke<CheckpointState>("agentos_checkpoint_create",
      { goalId: selected, label: val("agentos-cp-label") }).then((st) => {
      checkpointOut = `检查点已创建（共 ${st.items.length} 个）：` +
        `${st.items[0]?.label ?? ""}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-cp-auto-save") {
    void invoke<CheckpointState>("agentos_checkpoint_policy_set",
      { goalId: selected,
        autoBeforeDispatch: checked("agentos-cp-auto") }).then((st) => {
      checkpointOut = `派发前自动快照：${st.autoBeforeDispatch ? "开" : "关"}`;
      return refresh();
    }).catch(fail);
  }
  if (t.dataset.agentosCpRestore) {
    void invoke<CheckpointState & { restoredLabel: string;
      safetyCheckpointId: string }>("agentos_checkpoint_restore",
      { goalId: selected, checkpointId: t.dataset.agentosCpRestore })
      .then((r) => {
        checkpointOut = `已回滚到「${r.restoredLabel}」` +
          `（安全快照 ${r.safetyCheckpointId.slice(0, 8)}… 可再回滚回来；` +
          "事件账本保留）";
        return refresh();
      }).catch(fail);
  }
  if (t.dataset.agentosCpDelete) {
    void invoke("agentos_checkpoint_delete",
      { goalId: selected, checkpointId: t.dataset.agentosCpDelete })
      .then(refresh).catch(fail);
  }
  if (t.dataset.agentosCpDiffFrom) {
    cpDiffFrom = t.dataset.agentosCpDiffFrom;
    checkpointOut = "已设 diff 起点，再点另一检查点的「与起点 diff」";
    void refresh();
  }
  if (t.dataset.agentosCpDiffTo) {
    if (!cpDiffFrom) {
      checkpointOut = "先点一个检查点的「设为 diff 起点」";
      void refresh();
    } else {
      void invoke<{ fromLabel: string; toLabel: string;
        changes: string[]; note: string }>("agentos_checkpoint_diff",
        { goalId: selected, fromId: cpDiffFrom,
          toId: t.dataset.agentosCpDiffTo }).then((r) => {
        checkpointOut = `「${r.fromLabel}」→「${r.toLabel}」${r.note}` +
          (r.changes.length ? `：\n${r.changes.map((c) => `- ${c}`).join("\n")}` : "");
        return refresh();
      }).catch(fail);
    }
  }

  if (t.id === "agentos-vf-save") {
    void invoke<VerifierState>("agentos_verifier_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-vf-enabled"),
        requiredKeywords: csv("agentos-vf-required"),
        forbiddenKeywords: csv("agentos-vf-forbidden"),
        minLen: num("agentos-vf-minlen", 0),
        needJson: checked("agentos-vf-json"),
        jsonRequiredFields: csv("agentos-vf-fields"),
        useRubric: checked("agentos-vf-rubric"),
        critiqueEnabled: checked("agentos-vf-critique"),
        maxRounds: num("agentos-vf-maxrounds", 3) },
    }).then((st) => {
      verifierOut = `Verifier 已保存：enabled=${st.policy.enabled} ` +
        `critique=${st.policy.critiqueEnabled} ` +
        `返工上限 ${st.policy.maxRounds}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-vf-check") {
    void invoke<{ action: string; passed: boolean;
      checks: { name: string; passed: boolean; detail: string }[];
      critiqueSkipped: boolean; note: string }>("agentos_verifier_check",
      { goalId: selected, nodeId: "", text: area("agentos-vf-text") })
      .then((r) => {
        verifierOut = `确定性检查 ${r.passed ? "通过" : "未通过"} → ` +
          `${r.action}（critique ${r.critiqueSkipped ? "已跳过" : "待派账号"}）` +
          `：${r.note}\n` + r.checks.map((c) =>
            `- ${c.passed ? "✓" : "✗"} ${c.name}：${c.detail}`).join("\n");
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-inj-save") {
    void invoke<{ policy: InjectionState["policy"] }>(
      "agentos_injection_set", {
        goalId: selected,
        policy: { enabled: checked("agentos-inj-enabled"),
          action: sel("agentos-inj-action") || "block",
          threshold: num("agentos-inj-threshold", 3),
          extraPatterns: csv("agentos-inj-extra") },
      }).then((r) => {
        injectionOut = `注入防护已保存：enabled=${r.policy.enabled} ` +
          `action=${r.policy.action} threshold=${r.policy.threshold}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-inj-scan") {
    void invoke<{ allowed: boolean; score: number; threshold: number;
      hits: { pattern: string; weight: number }[]; output: string;
      action: string; note: string }>("agentos_injection_scan",
      { goalId: selected, stage: "input", text: area("agentos-inj-text") })
      .then((r) => {
        injectionOut = `评分 ${r.score}/${r.threshold} → ${r.action} ` +
          `放行=${r.allowed}：${r.note}` +
          (r.hits.length ? `\n命中：${r.hits.map((h) =>
            `${h.pattern}(+${h.weight})`).join("、")}` : "") +
          (r.action === "strip" ? `\n剥离后：\n${r.output}` : "");
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-exp-save") {
    void invoke<ExperimentState>("agentos_experiment_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-exp-enabled"),
        mode: sel("agentos-exp-mode") || "shadow",
        variantInstruction: area("agentos-exp-variant").trim(),
        canaryPercent: num("agentos-exp-percent", 20),
        minSamples: num("agentos-exp-minsamples", 5),
        rollbackMargin: num("agentos-exp-margin", 10) },
    }).then((st) => {
      experimentOut = `实验已保存：enabled=${st.policy.enabled} ` +
        `mode=${st.policy.mode} canary=${st.policy.canaryPercent}% ` +
        `建议：${st.recommendation}`;
      return refresh();
    }).catch(fail);
  }

  if (t.id === "agentos-hook-save") {
    const rules = area("agentos-hook-rules").split("\n")
      .map((x) => x.trim()).filter(Boolean).map((line) => {
        const parts = line.split("|");
        return { name: (parts[0] ?? "").trim(),
          eventPrefix: (parts[1] ?? "").trim(),
          action: (parts[2] ?? "note").trim(),
          text: parts.slice(3).join("|").trim() };
      });
    void invoke<HooksState>("agentos_hooks_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-hook-enabled"), rules },
    }).then((st) => {
      hooksOut = `钩子已保存：enabled=${st.policy.enabled} ` +
        `规则 ${st.policy.rules.length} 条（水位已对齐，不回放历史）`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-hook-run") {
    void invoke<{ fired: number; note: string }>("agentos_hooks_run",
      { goalId: selected }).then((r) => {
      hooksOut = r.note;
      return refresh();
    }).catch(fail);
  }
});

// 第十二轮卡片事件（轨迹/Grounding/工具护栏/记忆生命周期/允许清单/judge/保留）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const area = (id: string) =>
    (document.getElementById(id) as HTMLTextAreaElement)?.value ?? "";
  const sel = (id: string) =>
    (document.getElementById(id) as HTMLSelectElement)?.value ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const csv = (id: string) => val(id).split(/[,，、]/)
    .map((x) => x.trim()).filter(Boolean);
  const lines = (id: string) => area(id).split("\n")
    .map((x) => x.trim()).filter(Boolean);

  if (t.id === "agentos-traj-save") {
    void invoke<TrajectoryState>("agentos_trajectory_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-traj-enabled"),
        sampleRatePercent: num("agentos-traj-rate", 50),
        alertBelow: num("agentos-traj-alert", 55) },
    }).then((st) => {
      trajectoryOut = `在线评测已保存：enabled=${st.policy.enabled} ` +
        `采样率 ${st.policy.sampleRatePercent}% 告警线 ${st.policy.alertBelow}` +
        `（当前目标${st.inSample ? "在" : "不在"}采样桶）`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-traj-score" || t.id === "agentos-traj-force") {
    void invoke<{ score: number; grade: string; note: string;
      breakdown: Record<string, number>;
      signals: Record<string, unknown> }>("agentos_trajectory_score",
      { goalId: selected, force: t.id === "agentos-traj-force" })
      .then((r) => {
        trajectoryOut = `轨迹分 ${r.score}（${r.grade}）：${r.note}\n` +
          `成功 ${r.breakdown.success}/40 · 重试 ${r.breakdown.retry}/15 · ` +
          `Rubric ${r.breakdown.rubric}/20 · verifier ${r.breakdown.verifier}/15 · ` +
          `预算 ${r.breakdown.budget}/10\n信号：${JSON.stringify(r.signals)}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-traj-sample") {
    void invoke<{ note: string;
      sampled: { title: string; score: number; grade: string }[] }>(
      "agentos_trajectory_sample_run")
      .then((r) => {
        trajectoryOut = r.note +
          (r.sampled.length ? "\n" + r.sampled.map((x) =>
            `「${x.title}」${x.score}（${x.grade}）`).join("；") : "");
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-gr-save") {
    void invoke<GroundingState>("agentos_grounding_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-gr-enabled"),
        minCoveragePercent: num("agentos-gr-coverage", 30),
        action: sel("agentos-gr-action") || "warn",
        maxRounds: num("agentos-gr-rounds", 2),
        requireKbMatch: checked("agentos-gr-kb") },
    }).then((st) => {
      groundingOut = `Grounding 已保存：enabled=${st.policy.enabled} ` +
        `覆盖≥${st.policy.minCoveragePercent}% 动作 ${st.policy.action}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-gr-check") {
    void invoke<{ action: string; note: string;
      report?: { coveragePercent: number; claimSentences: number;
        citedSentences: number; citations: string[];
        kbMatched: string[]; unknownSources: string[] } }>(
      "agentos_grounding_check",
      { goalId: selected, nodeId: "", text: area("agentos-gr-text") })
      .then((r) => {
        groundingOut = `${r.note}` + (r.report
          ? `\n覆盖 ${r.report.coveragePercent}%` +
            `（${r.report.citedSentences}/${r.report.claimSentences} 句）` +
            `\n引用：${r.report.citations.join("、") || "无"}` +
            `\n知识库命中：${r.report.kbMatched.join("、") || "无"}` +
            `\n无法核实：${r.report.unknownSources.join("、") || "无"}`
          : "");
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-tg-save") {
    void invoke<ToolGuardState>("agentos_tool_guard_set", {
      policy: { enabled: checked("agentos-tg-enabled"),
        action: sel("agentos-tg-action") || "block",
        maxArgChars: num("agentos-tg-maxlen", 20000),
        checkPii: checked("agentos-tg-pii"),
        riskKeywords: csv("agentos-tg-keywords") },
    }).then((st) => {
      toolGuardOut = `工具参数护栏已保存：enabled=${st.policy.enabled} ` +
        `动作 ${st.policy.action}（MCP/沙箱工具调用前生效）`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-tg-check") {
    void invoke<{ allowed: boolean; action: string; note: string;
      findings: { kind: string; severity: string; detail: string }[] }>(
      "agentos_tool_guard_check",
      { tool: val("agentos-tg-tool") || "tool",
        args: val("agentos-tg-args") })
      .then((r) => {
        toolGuardOut = `放行=${r.allowed} 动作=${r.action}：${r.note}` +
          (r.findings.length ? "\n" + r.findings.map((f) =>
            `[${f.severity}] ${f.detail}`).join("\n") : "");
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-ml-save") {
    void invoke<MemoryLifecycleState>("agentos_memory_lifecycle_set", {
      policy: { enabled: checked("agentos-ml-enabled"),
        halfLifeDays: num("agentos-ml-half", 30),
        archiveAfterDays: num("agentos-ml-archive", 90),
        mergeThreshold: num("agentos-ml-merge", 0.85),
        minStrength: num("agentos-ml-strength", 0.15) },
    }).then((st) => {
      memoryLifecycleOut = `记忆生命周期已保存：活跃 ${st.active} 条 · ` +
        `归档 ${st.archived} 条`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-ml-consolidate") {
    void invoke<{ note: string;
      merged: { kept: string; archived: string;
        similarity: number }[] }>("agentos_memory_lifecycle_consolidate")
      .then((r) => {
        memoryLifecycleOut = r.note + (r.merged.length ? "\n" +
          r.merged.map((m) =>
            `「${m.archived}」→合并入「${m.kept}」（相似 ${m.similarity}）`)
            .join("\n") : "");
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-ml-decay") {
    void invoke<{ note: string;
      decayed: { title: string; ageDays: number;
        strength: number }[] }>("agentos_memory_lifecycle_decay")
      .then((r) => {
        memoryLifecycleOut = r.note + (r.decayed.length ? "\n" +
          r.decayed.map((d) =>
            `「${d.title}」${d.ageDays} 天 强度 ${d.strength}`).join("\n")
          : "");
        return refresh();
      }).catch(fail);
  }
  const mlTouch = t.getAttribute("data-agentos-ml-touch");
  if (mlTouch) {
    void invoke<MemoryLifecycleState>("agentos_memory_lifecycle_touch",
      { id: mlTouch })
      .then((st) => {
        memoryLifecycleOut = `已强化记忆（取消归档+计频）：活跃 ${st.active} 条`;
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-al-save") {
    void invoke<typeof toolAllowlist>("agentos_tool_allowlist_set", {
      policy: { enabled: checked("agentos-al-enabled"),
        allowedPaths: lines("agentos-al-paths"),
        allowedDomains: lines("agentos-al-domains") },
    }).then((st) => {
      allowlistOut = `允许清单已保存：enabled=${st?.policy.enabled} ` +
        `路径 ${st?.policy.allowedPaths.length ?? 0} 条 · ` +
        `域名 ${st?.policy.allowedDomains.length ?? 0} 条` +
        (st?.policy.enabled && !st.policy.allowedPaths.length
          ? "（注意：路径清单为空，文件工具将全部拒绝）" : "");
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-al-check") {
    void invoke<{ allowed: boolean; note: string }>(
      "agentos_tool_allowlist_check",
      { kind: sel("agentos-al-kind") || "path",
        value: val("agentos-al-value") })
      .then((r) => {
        allowlistOut = `允许=${r.allowed}：${r.note}`;
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-judge-save") {
    void invoke<JudgeState>("agentos_judge_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-judge-enabled"),
        judgePrompt: area("agentos-judge-prompt"),
        frozenHash: judgeState?.policy.frozenHash ?? "",
        frozenAtMs: judgeState?.policy.frozenAtMs ?? 0,
        minPairs: num("agentos-judge-minpairs", 8) },
    }).then((st) => {
      judgeOut = `judge 已保存：frozen=${st.frozen}。${st.recommendation}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-judge-freeze") {
    void invoke<JudgeState>("agentos_judge_freeze", { goalId: selected })
      .then((st) => {
        judgeOut = `judge 已冻结（${st.policy.frozenHash.slice(0, 12)}…），` +
          `后续配对按此版本统计。${st.recommendation}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-judge-record") {
    void invoke<JudgeState & { lastWinner?: string }>(
      "agentos_judge_record_pair",
      { goalId: selected, nodeId: val("agentos-judge-node"),
        baselineScore: num("agentos-judge-base", 0),
        variantScore: num("agentos-judge-var", 0) })
      .then((st) => {
        judgeOut = `配对已记录，胜者 ${st.lastWinner ?? ""}。` +
          st.recommendation;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-judge-auto") {
    void invoke<JudgeState & { note?: string }>(
      "agentos_judge_auto_pair", { goalId: selected })
      .then((st) => {
        judgeOut = `${st.note ?? ""}。${st.recommendation}`;
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-ret-save") {
    void invoke<RetentionState>("agentos_retention_set", {
      policy: { enabled: checked("agentos-ret-enabled"),
        goalRetentionDays: num("agentos-ret-goal", 180),
        artifactRetentionDays: num("agentos-ret-artifact", 90),
        claimRetentionDays: num("agentos-ret-claim", 90),
        checkpointRetentionDays: num("agentos-ret-checkpoint", 30) },
    }).then((st) => {
      retentionOut = `保留策略已保存：enabled=${st.policy.enabled}，` +
        `预览过期终态目标 ${st.preview.expiredTerminalGoals} 个`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-ret-run") {
    void invoke<{ note: string }>("agentos_retention_run")
      .then((r) => {
        retentionOut = r.note;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-ret-delete") {
    void invoke<{ note: string; counts: Record<string, number> }>(
      "agentos_retention_delete_goal",
      { goalId: selected, confirm: val("agentos-ret-confirm") })
      .then((r) => {
        retentionOut = `${r.note}\n删除计数：${JSON.stringify(r.counts)}`;
        selected = "";
        return refresh();
      }).catch(fail);
  }
});

// §16 卡片事件（记忆投毒隔离/回归门/工具作用域）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const area = (id: string) =>
    (document.getElementById(id) as HTMLTextAreaElement)?.value ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const lines = (id: string) => area(id).split("\n")
    .map((x) => x.trim()).filter(Boolean);

  if (t.id === "agentos-mg-save") {
    void invoke<MemoryGuardState>("agentos_memory_guard_set", {
      policy: { enabled: checked("agentos-mg-enabled"),
        threshold: num("agentos-mg-threshold", 3),
        quarantineOnWrite: checked("agentos-mg-onwrite") },
    }).then((st) => {
      memoryGuardOut = `记忆投毒防护已保存：enabled=${st.policy.enabled} ` +
        `阈值 ${st.policy.threshold}，隔离中 ${st.quarantined} 条`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-mg-scan") {
    void invoke<{ note: string;
      flagged: { title: string; score: number;
        patterns: string[] }[] }>("agentos_memory_guard_scan")
      .then((r) => {
        memoryGuardOut = r.note + (r.flagged.length ? "\n" +
          r.flagged.map((f) =>
            `「${f.title}」评分 ${f.score}（${f.patterns.join("、")}）`)
            .join("\n") : "");
        return refresh();
      }).catch(fail);
  }
  const mgRelease = t.getAttribute("data-agentos-mg-release");
  if (mgRelease) {
    void invoke<MemoryGuardState>("agentos_memory_guard_release",
      { id: mgRelease })
      .then((st) => {
        memoryGuardOut = `已释放隔离记忆，隔离中剩 ${st.quarantined} 条`;
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-reg-save") {
    void invoke<RegressionState>("agentos_regression_set", {
      policy: { enabled: checked("agentos-reg-enabled"),
        tolerancePoints: num("agentos-reg-tolerance", 5),
        promoteBelow: num("agentos-reg-promote", 55) },
    }).then((st) => {
      regressionOut = `回归门已保存：enabled=${st.policy.enabled}。${st.verdict}`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-reg-snapshot") {
    void invoke<RegressionState>("agentos_regression_snapshot")
      .then((st) => {
        regressionOut = `基线已建：均分 ${st.baseline?.avgScore ?? 0}` +
          `（${st.baseline?.samples ?? 0} 样本）。${st.verdict}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-reg-check") {
    void invoke<RegressionState>("agentos_regression_check")
      .then((st) => {
        regressionOut = st.verdict;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-reg-promote-btn") {
    void invoke<{ note: string;
      promoted: { title: string; status: string }[] }>(
      "agentos_regression_promote")
      .then((r) => {
        regressionOut = r.note + (r.promoted.length ? "\n" +
          r.promoted.map((x) => `「${x.title}」（${x.status}）`).join("；")
          : "");
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-scope-save") {
    void invoke<ToolScopeState>("agentos_tool_scope_set", {
      policy: { enabled: checked("agentos-scope-enabled"),
        allowedPrefixes: lines("agentos-scope-prefixes") },
    }).then((st) => {
      toolScopeOut = `工具作用域已保存：enabled=${st.policy.enabled} ` +
        `前缀 ${st.policy.allowedPrefixes.length} 条` +
        (st.policy.enabled && !st.policy.allowedPrefixes.length
          ? "（注意：清单为空，全部工具将被拒绝，除非 JIT 授权）" : "");
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-scope-grant") {
    void invoke<ToolScopeState>("agentos_tool_scope_grant", {
      toolPrefix: val("agentos-scope-grant-prefix"),
      minutes: num("agentos-scope-grant-minutes", 60),
      reason: val("agentos-scope-grant-reason"),
    }).then((st) => {
      toolScopeOut = `JIT 授权已发放，生效中授权 ` +
        `${st.grants.filter((g) => g.active).length} 条`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-scope-check") {
    void invoke<{ allowed: boolean; note: string }>(
      "agentos_tool_scope_check", { tool: val("agentos-scope-test") })
      .then((r) => {
        toolScopeOut = `允许=${r.allowed}：${r.note}`;
        return refresh();
      }).catch(fail);
  }
});

// 第十三轮卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const area = (id: string) =>
    (document.getElementById(id) as HTMLTextAreaElement)?.value ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const lines = (id: string) => area(id).split("\n")
    .map((x) => x.trim()).filter(Boolean);

  if (t.id === "agentos-ah-save") {
    void invoke<A2aHostsState>("agentos_a2a_hosts_set", {
      policy: { enabled: checked("agentos-ah-enabled"),
        allowedHosts: lines("agentos-ah-hosts"),
        allowPrivate: checked("agentos-ah-private"),
        maxRedirects: num("agentos-ah-redirects", 3) },
    }).then((st) => {
      a2aHostsOut = `allowedHosts 已保存：enabled=${st.policy.enabled} ` +
        `域名 ${st.policy.allowedHosts.length} 条` +
        (st.policy.enabled && !st.policy.allowedHosts.length
          ? "（注意：清单为空，远程 agent 全部将被拒绝）" : "") +
        (st.agents.some((a) => !a.allowed)
          ? `\n⚠ 已登记 agent 中有 ${st.agents.filter((a) => !a.allowed).length} 个不在清单内，调用将被拦截` : "");
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-ah-check") {
    void invoke<{ allowed: boolean; note: string }>(
      "agentos_a2a_hosts_check", { url: val("agentos-ah-test") })
      .then((r) => {
        a2aHostsOut = `允许=${r.allowed}：${r.note}`;
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-ef-load") {
    const datasetId = val("agentos-ef-dataset");
    void invoke<EvalFreezeState>("agentos_eval_freeze_get", { datasetId })
      .then((st) => {
        evalFreeze = st;
        evalFreezeOut = `已载入评测集 ${st.items.length} 条`;
        return refresh();
      }).catch(fail);
  }
  const efPart = t.getAttribute("data-agentos-ef-part");
  if (efPart) {
    const [itemId, partition] = efPart.split(":");
    void invoke<EvalFreezeState>("agentos_eval_partition_set",
      { itemId, partition })
      .then((st) => {
        evalFreeze = st;
        evalFreezeOut = `条目已移入 ${partition} 分区`;
        return refresh();
      }).catch(fail);
  }
  const efFreeze = t.getAttribute("data-agentos-ef-freeze");
  if (efFreeze) {
    void invoke<EvalFreezeState>("agentos_eval_freeze_create", {
      datasetId: evalFreeze?.datasetId ?? "", partition: efFreeze,
      label: "",
    }).then((st) => {
      evalFreeze = st;
      evalFreezeOut = st.note ?? `已冻结 ${efFreeze} 分区`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-ef-passk") {
    void invoke<{ note: string;
      byPartition: Record<string, { passAtK: number;
        passCaretK: number; items: number }>;
      flaky: { inputPreview: string; partition: string;
        passes: number; runs: number }[] }>(
      "agentos_eval_passk",
      { datasetId: evalFreeze?.datasetId ?? "",
        k: num("agentos-ef-k", 3) })
      .then((r) => {
        evalFreezeOut = r.note + "\n" +
          Object.entries(r.byPartition)
            .filter(([, v]) => v.items > 0)
            .map(([p, v]) => `${p}（${v.items} 条）：pass@k=${v.passAtK}% · pass^k=${v.passCaretK}%`)
            .join("\n") +
          (r.flaky.length ? "\n不稳定条目：\n" + r.flaky.map((f) =>
            `「${f.inputPreview}」（${f.partition}）${f.passes}/${f.runs} 过`).join("\n") : "");
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-rp-snapshot") {
    if (!selected) { message = "先选择目标"; void refresh(); return; }
    void invoke<ReplayState>("agentos_replay_snapshot",
      { goalId: selected, label: val("agentos-rp-label") })
      .then((st) => {
        replayOut = st.note ?? "已打轨迹快照";
        return refresh();
      }).catch(fail);
  }
  const rpDiff = t.getAttribute("data-agentos-rp-diff");
  if (t.id === "agentos-rp-diff" || rpDiff) {
    if (!selected) { message = "先选择目标"; void refresh(); return; }
    void invoke<{ note: string;
      diff: { nodeChanges: { title: string; detail: string }[];
        eventChanges: { kind: string; baseline: number;
          current: number }[];
        sideEffectChanges: { effect: string; baseline: number;
          current: number }[] };
      replay: { note: string; violations: string[] } }>(
      "agentos_replay_diff",
      { goalId: selected, snapshotId: rpDiff ?? "" })
      .then((r) => {
        replayOut = r.note +
          (r.diff.nodeChanges.length ? "\n节点变化：\n" +
            r.diff.nodeChanges.map((c) => `「${c.title}」${c.detail}`).join("\n") : "") +
          (r.diff.eventChanges.length ? "\n事件变化：" +
            r.diff.eventChanges.map((c) => `${c.kind} ${c.baseline}→${c.current}`).join("；") : "") +
          (r.diff.sideEffectChanges.length ? "\n副作用变化：" +
            r.diff.sideEffectChanges.map((c) => `${c.effect} ${c.baseline}→${c.current}`).join("；") : "") +
          `\n${r.replay.note}` +
          (r.replay.violations.length ? "\n" + r.replay.violations.join("\n") : "");
        return refresh();
      }).catch(fail);
  }

  const dlArgs = () => ({ source: val("agentos-dl-source"),
    verdict: val("agentos-dl-verdict"),
    keyword: val("agentos-dl-keyword") });
  if (t.id === "agentos-dl-query") {
    void invoke<DecisionLogState>("agentos_decision_log_query",
      { ...dlArgs(), limit: 50 })
      .then((st) => {
        decisionLog = st;
        decisionLogOut = `查询命中 ${st.total} 条：allow ${st.allow} · deny ${st.deny} · 挂门 ${st.gate} · info ${st.info}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-dl-export-md" || t.id === "agentos-dl-export-json") {
    void invoke<{ rows: number; text: string }>(
      "agentos_decision_log_export",
      { ...dlArgs(),
        format: t.id.endsWith("json") ? "json" : "markdown" })
      .then((r) => {
        decisionLogOut = `已导出 ${r.rows} 条决策记录（可复制存档）：\n${r.text}`;
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-sl-save") {
    void invoke<StepLimitState>("agentos_step_limit_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-sl-enabled"),
        maxRoundsPerGoal: num("agentos-sl-rounds", 20),
        maxStepsPerNode: num("agentos-sl-steps", 12) },
    }).then((st) => {
      stepLimitOut = `硬上限已保存：enabled=${st.policy.enabled} ` +
        `轮次≤${st.policy.maxRoundsPerGoal || "不限"} · 步数≤${st.policy.maxStepsPerNode || "不限"}` +
        `（当前目标已用轮次 ${st.roundsUsed}）`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-sl-reset") {
    if (!selected) { message = "先选择目标"; void refresh(); return; }
    void invoke<StepLimitState>("agentos_step_limit_reset",
      { goalId: selected })
      .then(() => {
        stepLimitOut = "当前目标轮次/步数计数已重置";
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-me-save") {
    void invoke<MemoryExpiryState>("agentos_memory_expiry_set", {
      policy: { enabled: checked("agentos-me-enabled"),
        unverifiedTtlDays: num("agentos-me-ttl", 30),
        quarantineTtlDays: num("agentos-me-qtl", 14),
        reviewWithinDays: num("agentos-me-review", 7) },
    }).then((st) => {
      memoryExpiryOut = `自动过期已保存：enabled=${st.policy.enabled} ` +
        `未验证 ${st.policy.unverifiedTtlDays} 天 / 隔离 ${st.policy.quarantineTtlDays} 天到期归档，` +
        `临近到期需复核 ${st.reviewDue} 条`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-me-sweep") {
    void invoke<{ note: string;
      expired: { title: string; trust: string }[];
      review: { title: string; daysLeft: number }[] }>(
      "agentos_memory_expiry_sweep")
      .then((r) => {
        memoryExpiryOut = r.note +
          (r.expired.length ? "\n已归档：" +
            r.expired.map((m) => `「${m.title}」（${m.trust}）`).join("；") : "") +
          (r.review.length ? "\n需复核：" +
            r.review.map((m) => `「${m.title}」剩 ${m.daysLeft} 天`).join("；") : "");
        return refresh();
      }).catch(fail);
  }
  const meVerify = t.getAttribute("data-agentos-me-verify");
  if (meVerify) {
    void invoke<MemoryExpiryState>("agentos_memory_expiry_verify",
      { id: meVerify })
      .then(() => {
        memoryExpiryOut = "已人工验证该记忆（恢复注入、永不过期）";
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-jc-save") {
    void invoke<JudgeCalibrationState>(
      "agentos_judge_calibration_set", {
        goalId: selected,
        policy: { enabled: checked("agentos-jc-enabled"),
          minSamples: num("agentos-jc-min", 10),
          minAgreementPercent: num("agentos-jc-agree", 80),
          maxScoreMae: num("agentos-jc-mae", 15) },
      }).then((st) => {
        judgeCalibrationOut = `校准跟踪已保存：${st.verdict}`;
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-jc-record") {
    if (!selected) { message = "先选择目标"; void refresh(); return; }
    void invoke<JudgeCalibrationState>(
      "agentos_judge_calibration_record", {
        goalId: selected, label: val("agentos-jc-label"),
        humanWinner: val("agentos-jc-human"),
        judgeWinner: val("agentos-jc-judge"),
        humanScore: num("agentos-jc-hscore", 80),
        judgeScore: num("agentos-jc-jscore", 80),
      }).then((st) => {
        judgeCalibrationOut = `标注已录入（样本 ${st.samples}）：${st.verdict}`;
        return refresh();
      }).catch(fail);
  }
});

// §17 卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-mp-save") {
    void invoke<McpPinState>("agentos_mcp_pin_set", {
      policy: { enabled: checked("agentos-mp-enabled"),
        blockOnDrift: checked("agentos-mp-drift"),
        blockOnPoison: checked("agentos-mp-poison"),
        poisonThreshold: num("agentos-mp-threshold", 3) },
    }).then((st) => {
      mcpPinOut = `定义钉住已保存：enabled=${st.policy.enabled}，` +
        `漂移 ${st.drifted} 个、疑似投毒 ${st.suspicious} 个` +
        (st.policy.enabled && st.tools.some((x) => !x.pinned)
          ? "（注意：有未钉住工具，调用将被拦截，先一键钉住）" : "");
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-mp-pinall") {
    void invoke<McpPinState>("agentos_mcp_pin_all")
      .then((st) => {
        mcpPinOut = st.note ?? "已钉住全部定义";
        return refresh();
      }).catch(fail);
  }
  const mpRelease = t.getAttribute("data-agentos-mp-release");
  if (mpRelease) {
    const [serverId, tool] = mpRelease.split(":");
    void invoke<McpPinState>("agentos_mcp_pin_release",
      { serverId, tool })
      .then(() => {
        mcpPinOut = `已复核释放工具「${tool}」新定义`;
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-rq-save") {
    void invoke<ReviewQueueState>("agentos_review_queue_set", {
      policy: { enabled: checked("agentos-rq-enabled"),
        trajectoryBelow: num("agentos-rq-traj", 55),
        groundingBelow: num("agentos-rq-ground", 50) },
    }).then((st) => {
      reviewQueueOut = `复核队列已保存：enabled=${st.policy.enabled}，待复核 ${st.pending} 条`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-rq-scan") {
    void invoke<ReviewQueueState>("agentos_review_queue_scan")
      .then((st) => {
        reviewQueueOut = st.note ?? "扫描完成";
        return refresh();
      }).catch(fail);
  }
  const rqResolve = t.getAttribute("data-agentos-rq-resolve");
  if (rqResolve) {
    const [id, label] = rqResolve.split(":");
    void invoke<ReviewQueueState>("agentos_review_queue_resolve",
      { id, label, note: "" })
      .then((st) => {
        reviewQueueOut = st.note ?? `已标注 ${label}`;
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-dr-save") {
    void invoke<DriftState>("agentos_drift_set", {
      policy: { enabled: checked("agentos-dr-enabled"),
        warnPsi: num("agentos-dr-warn", 0.1),
        alertPsi: num("agentos-dr-alert", 0.25) },
    }).then((st) => {
      driftOut = st.note;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-dr-snapshot") {
    void invoke<DriftState>("agentos_drift_snapshot",
      { label: val("agentos-dr-label") })
      .then((st) => {
        driftOut = st.note;
        return refresh();
      }).catch(fail);
  }
});

// 第十四轮卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const csv = (id: string) => val(id).split(",")
    .map((x) => x.trim()).filter(Boolean);
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-dg-save") {
    void invoke<DelegationState>("agentos_delegation_set", {
      policy: { enabled: checked("agentos-dg-enabled"),
        blockOnViolation: checked("agentos-dg-block"),
        ttlHours: num("agentos-dg-ttl", 24) },
    }).then((st) => { delegationOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-dg-record") {
    void invoke<DelegationState>("agentos_delegation_record", {
      goalId: selected, parentAgent: val("agentos-dg-parent"),
      childAgent: val("agentos-dg-child"),
      parentScopes: csv("agentos-dg-parent-scopes"),
      taskScopes: csv("agentos-dg-task-scopes"),
      requestedScopes: csv("agentos-dg-requested"),
    }).then((st) => {
      delegationOut = st.note +
        (st.grantedScopes?.length
          ? `\n授予：${st.grantedScopes.join("、")}` : "");
      return refresh();
    }).catch(fail);
  }

  if (t.id === "agentos-id-sync") {
    void invoke<IdentityState>("agentos_identity_sync")
      .then((st) => { identityOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-id-upsert") {
    const days = num("agentos-id-days", 0);
    void invoke<IdentityState>("agentos_identity_upsert", {
      kind: val("agentos-id-kind") || "manual",
      name: val("agentos-id-name"), owner: val("agentos-id-owner"),
      tools: [], credentialRef: "",
      expiresAtMs: days > 0 ? Date.now() + days * 86400000 : 0,
      note: "",
    }).then((st) => { identityOut = st.note; return refresh(); })
      .catch(fail);
  }
  const idDelete = t.getAttribute("data-agentos-id-delete");
  if (idDelete) {
    void invoke<IdentityState>("agentos_identity_delete",
      { id: idDelete })
      .then((st) => { identityOut = st.note; return refresh(); })
      .catch(fail);
  }

  if (t.id === "agentos-at-save") {
    const rules = csv("agentos-at-rules").map((r) => {
      const [pattern, tier] = r.split("=").map((x) => x.trim());
      return { pattern: pattern ?? "", tier: tier ?? "confirmation" };
    }).filter((r) => r.pattern);
    void invoke<ActionTierState>("agentos_action_tier_set", {
      policy: { enabled: checked("agentos-at-enabled"), rules,
        confirmationKeywords:
          actionTierState?.policy.confirmationKeywords ?? [],
        prohibitedKeywords: csv("agentos-at-prohibited") },
    }).then((st) => {
      actionTierOut = `动作分级已保存：enabled=${st.policy.enabled}，` +
        `自定义规则 ${st.policy.rules.length} 条`;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-at-check") {
    void invoke<{ tier: string; reason: string; note: string }>(
      "agentos_action_tier_check",
      { tool: val("agentos-at-tool"), args: val("agentos-at-args") })
      .then((r) => { actionTierOut = r.note; return refresh(); })
      .catch(fail);
  }

  if (t.id === "agentos-ss-save") {
    void invoke<StratifiedState>("agentos_stratified_set", {
      policy: { enabled: checked("agentos-ss-enabled"),
        baseRatePercent: num("agentos-ss-rate", 10),
        longTrajectoryNodes: num("agentos-ss-long", 8),
        riskKeywords: stratifiedState?.policy.riskKeywords ?? [],
        adaptive: checked("agentos-ss-adaptive") },
    }).then((st) => { stratifiedOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ss-run") {
    if (!selected) { message = "先选择目标"; void refresh(); return; }
    void invoke<StratifiedState>("agentos_stratified_run",
      { goalId: selected })
      .then((st) => { stratifiedOut = st.note; return refresh(); })
      .catch(fail);
  }

  if (t.id === "agentos-ind-save") {
    void invoke<InputDriftState>("agentos_input_drift_set", {
      policy: { enabled: checked("agentos-ind-enabled"),
        warnPsi: num("agentos-ind-warn", 0.1),
        alertPsi: num("agentos-ind-alert", 0.25),
        newTermMinSharePercent:
          inputDriftState?.policy.newTermMinSharePercent ?? 3 },
    }).then((st) => { inputDriftOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ind-snapshot") {
    void invoke<InputDriftState>("agentos_input_drift_snapshot",
      { label: val("agentos-ind-label") })
      .then((st) => { inputDriftOut = st.note; return refresh(); })
      .catch(fail);
  }

  if (t.id === "agentos-tr-save") {
    void invoke<TranscriptState>("agentos_transcript_set", {
      policy: { enabled: checked("agentos-tr-enabled"),
        maxContentChars:
          transcriptState?.policy.maxContentChars ?? 20000 },
    }).then((st) => { transcriptOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tr-export") {
    if (!selected) { message = "先选择目标"; void refresh(); return; }
    void invoke<TranscriptState>("agentos_transcript_export",
      { goalId: selected })
      .then((st) => {
        transcriptOut = `${st.note}\n${st.markdown ?? ""}`;
        return refresh();
      }).catch(fail);
  }

  if (t.id === "agentos-cr-save") {
    void invoke<CredRotationState>("agentos_cred_rotation_set", {
      policy: { enabled: checked("agentos-cr-enabled"),
        defaultRotateHours: num("agentos-cr-hours", 24),
        unusedDays: num("agentos-cr-unused", 30),
        warnAheadHours:
          credRotationState?.policy.warnAheadHours ?? 4 },
    }).then((st) => { credRotationOut = st.note; return refresh(); })
      .catch(fail);
  }
  const crSnooze = t.getAttribute("data-agentos-cr-snooze");
  if (crSnooze) {
    const item = credRotationState?.items
      .find((i) => i.name === crSnooze);
    void invoke<CredRotationState>("agentos_cred_rotation_update", {
      name: crSnooze, rotateHours: item?.rotateHours ?? 0,
      owner: item?.owner ?? "", note: item?.note ?? "",
      snoozeHours: 24,
    }).then((st) => {
      credRotationOut = `已延后「${crSnooze}」轮换提醒 24h`;
      void st; return refresh();
    }).catch(fail);
  }
});

// §18 卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-rg-save") {
    void invoke<ReleaseGateState>("agentos_release_gate_set", {
      policy: { enabled: checked("agentos-rg-enabled"),
        maxPassRateDropPercent: num("agentos-rg-drop", 3),
        maxTrajectoryDrop:
          releaseGateState?.policy.maxTrajectoryDrop ?? 5,
        maxSuccessDropPercent:
          releaseGateState?.policy.maxSuccessDropPercent ?? 5 },
    }).then((st) => { releaseGateOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-rg-snapshot") {
    void invoke<ReleaseGateState>("agentos_release_gate_snapshot",
      { label: val("agentos-rg-label") })
      .then((st) => { releaseGateOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-rg-check") {
    void invoke<ReleaseGateState>("agentos_release_gate_check",
      { changeLabel: val("agentos-rg-label") || "未命名变更" })
      .then((st) => { releaseGateOut = st.note; return refresh(); })
      .catch(fail);
  }

  if (t.id === "agentos-trl-save") {
    const rules = val("agentos-trl-rules").split(",")
      .map((x) => x.trim()).filter(Boolean).map((r) => {
        const parts = r.split(":");
        const windowMinutes = Number(parts.pop()) || 10;
        const maxCalls = Number(parts.pop()) || 60;
        return { pattern: parts.join(":"), maxCalls, windowMinutes };
      }).filter((r) => r.pattern);
    void invoke<ToolRateState>("agentos_tool_rate_set", {
      policy: { enabled: checked("agentos-trl-enabled"), rules,
        defaultMaxCalls: num("agentos-trl-default", 120),
        defaultWindowMinutes: num("agentos-trl-window", 10) },
    }).then((st) => { toolRateOut = st.note; return refresh(); })
      .catch(fail);
  }

  if (t.id === "agentos-ks-on" || t.id === "agentos-ks-off") {
    void invoke<KillSwitchState>("agentos_kill_switch_set", {
      active: t.id === "agentos-ks-on",
      reason: val("agentos-ks-reason"),
      ttlMinutes: num("agentos-ks-ttl", 0),
    }).then((st) => { killSwitchOut = st.note; return refresh(); })
      .catch(fail);
  }
});

// 第十五轮卡片处理（§18 候选 4-10）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-slo-save") {
    void invoke<SloState>("agentos_slo_set", {
      policy: { enabled: checked("agentos-slo-enabled"),
        costWarnPercent: num("agentos-slo-cost", 50),
        latencyWarnPercent: num("agentos-slo-latency", 50),
        minSamples: sloState?.policy.minSamples ?? 3 },
    }).then((st) => { sloOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-slo-snapshot") {
    void invoke<SloState>("agentos_slo_snapshot",
      { label: val("agentos-slo-label") })
      .then((st) => { sloOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-slo-check") {
    void invoke<SloState>("agentos_slo_check")
      .then((st) => { sloOut = st.note; return refresh(); })
      .catch(fail);
  }

  if (t.id === "agentos-msh-save") {
    void invoke<McpShadowState>("agentos_mcp_shadow_set", {
      policy: { enabled: checked("agentos-msh-enabled"),
        similarityThreshold: num("agentos-msh-sim", 0.8),
        blockOnShadow:
          mcpShadowState?.policy.blockOnShadow ?? true },
    }).then((st) => { mcpShadowOut = st.note; return refresh(); })
      .catch(fail);
  }
  const mshQ = t.getAttribute("data-agentos-msh-quarantine");
  if (mshQ) {
    const [serverId, tool] = mshQ.split("|");
    void invoke<McpShadowState>("agentos_mcp_shadow_quarantine", {
      serverId, tool, quarantined: t.getAttribute("data-q") === "1",
    }).then((st) => { mcpShadowOut = st.note; return refresh(); })
      .catch(fail);
  }

  if (t.id === "agentos-hj-save") {
    void invoke<HijackState>("agentos_hijack_set", {
      policy: { enabled: checked("agentos-hj-enabled"),
        minCoveragePercent: num("agentos-hj-coverage", 15),
        minOutputChars: hijackState?.policy.minOutputChars ?? 80 },
    }).then((st) => { hijackOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-hj-scan") {
    void invoke<HijackState>("agentos_hijack_scan",
      { goalId: selected })
      .then((st) => { hijackOut = st.note; return refresh(); })
      .catch(fail);
  }

  if (t.id === "agentos-cb-save") {
    void invoke<CircuitState>("agentos_circuit_set", {
      policy: { enabled: checked("agentos-cb-enabled"),
        failureRatePercent: num("agentos-cb-rate", 50),
        minSamples: num("agentos-cb-min", 5),
        windowMinutes: circuitState?.policy.windowMinutes ?? 60,
        cooldownMinutes: num("agentos-cb-cooldown", 15) },
    }).then((st) => { circuitOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-cb-reset") {
    void invoke<CircuitState>("agentos_circuit_reset", { subject: "" })
      .then((st) => { circuitOut = st.note; return refresh(); })
      .catch(fail);
  }
  const cbReset = t.getAttribute("data-agentos-cb-reset");
  if (cbReset) {
    void invoke<CircuitState>("agentos_circuit_reset",
      { subject: cbReset })
      .then((st) => { circuitOut = st.note; return refresh(); })
      .catch(fail);
  }

  if (t.id === "agentos-mi-save") {
    void invoke<MemoryIsolationState>("agentos_memory_isolation_set", {
      policy: { enabled: checked("agentos-mi-enabled"),
        sharedScopes:
          memoryIsolationState?.policy.sharedScopes
          ?? ["global", "feedback"] },
    }).then((st) => { memoryIsolationOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-mi-check") {
    void invoke<MemoryIsolationState>(
      "agentos_memory_isolation_check",
      { subject: val("agentos-mi-subject") })
      .then((st) => {
        memoryIsolationOut = `${st.note}\n可见：${
          (st.visibleTitles ?? []).join("、") || "（无）"}`;
        return refresh();
      }).catch(fail);
  }
  const miBind = t.getAttribute("data-agentos-mi-bind");
  if (miBind) {
    void invoke<MemoryIsolationState>("agentos_memory_isolation_bind", {
      memoryId: miBind, subject: val("agentos-mi-subject"),
    }).then((st) => { memoryIsolationOut = st.note; return refresh(); })
      .catch(fail);
  }

  if (t.id === "agentos-af-save") {
    void invoke<ApprovalFatigueState>("agentos_approval_fatigue_set", {
      policy: { enabled: checked("agentos-af-enabled"),
        rubberStampSeconds: num("agentos-af-seconds", 60),
        highApprovalPercent: num("agentos-af-rate", 95),
        minDecisions:
          approvalFatigueState?.policy.minDecisions ?? 10 },
    }).then((st) => { approvalFatigueOut = st.note; return refresh(); })
      .catch(fail);
  }

  if (t.id === "agentos-sc-save") {
    void invoke<SupplyChainState>("agentos_supply_chain_set", {
      policy: { enabled: checked("agentos-sc-enabled") },
    }).then((st) => { supplyChainOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-sc-snapshot") {
    void invoke<SupplyChainState>("agentos_supply_chain_snapshot",
      { label: val("agentos-sc-label") })
      .then((st) => { supplyChainOut = st.note; return refresh(); })
      .catch(fail);
  }
});

// §19 卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-ac-save") {
    void invoke<AuditChainState>("agentos_audit_chain_set", {
      policy: { enabled: checked("agentos-ac-enabled") },
    }).then((st) => { auditChainOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ac-anchor") {
    void invoke<AuditChainState>("agentos_audit_chain_anchor",
      { label: val("agentos-ac-label") })
      .then((st) => { auditChainOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-br-save") {
    void invoke<BlastRadiusState>("agentos_blast_radius_set", {
      policy: { enabled: checked("agentos-br-enabled"),
        maxScore: num("agentos-br-max", 50),
        requireApproval:
          blastRadiusState?.policy.requireApproval ?? true },
    }).then((st) => { blastRadiusOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-br-scan") {
    void invoke<BlastRadiusState>("agentos_blast_radius_scan",
      { goalId: selected })
      .then((st) => { blastRadiusOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-eg-save") {
    void invoke<EgressState>("agentos_egress_set", {
      policy: { enabled: checked("agentos-eg-enabled"),
        dailyByteLimit: num("agentos-eg-limit", 1000000),
        windowHours: num("agentos-eg-window", 24) },
    }).then((st) => { egressOut = st.note; return refresh(); })
      .catch(fail);
  }
});

// 第十六轮卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-eb-save") {
    void invoke<ErrorBudgetState>("agentos_error_budget_set", {
      policy: { enabled: checked("agentos-eb-enabled"),
        targetSuccessPercent: num("agentos-eb-target", 90),
        windowHours: num("agentos-eb-window", 24),
        minSamples: errorBudgetState?.policy.minSamples ?? 5,
        freezeOnExhaust: checked("agentos-eb-freeze") },
    }).then((st) => { errorBudgetOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-eb-check") {
    void invoke<ErrorBudgetState>("agentos_error_budget_check")
      .then((st) => { errorBudgetOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ta-save") {
    void invoke<ToolAnomalyState>("agentos_tool_anomaly_set", {
      policy: { enabled: checked("agentos-ta-enabled"),
        windowHours: num("agentos-ta-window", 1),
        baselineDays: toolAnomalyState?.policy.baselineDays ?? 7,
        zThreshold: num("agentos-ta-z", 3),
        minCalls: toolAnomalyState?.policy.minCalls ?? 5 },
    }).then((st) => { toolAnomalyOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ta-scan") {
    void invoke<ToolAnomalyState>("agentos_tool_anomaly_scan")
      .then((st) => { toolAnomalyOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-mq-save") {
    void invoke<MemoryQuarantineState>(
      "agentos_memory_quarantine_set", {
      policy: { enabled: checked("agentos-mq-enabled"),
        quarantineUnverified:
          memoryQuarantineState?.policy.quarantineUnverified
            ?? true },
    }).then((st) => {
      memoryQuarantineOut = st.note; return refresh();
    }).catch(fail);
  }
  const mqApprove = t.dataset.agentosMqApprove;
  if (mqApprove) {
    void invoke<MemoryQuarantineState>(
      "agentos_memory_quarantine_review",
      { memoryId: mqApprove, action: "approve" })
      .then((st) => {
        memoryQuarantineOut = st.note; return refresh();
      }).catch(fail);
  }
  const mqReject = t.dataset.agentosMqReject;
  if (mqReject) {
    void invoke<MemoryQuarantineState>(
      "agentos_memory_quarantine_review",
      { memoryId: mqReject, action: "reject" })
      .then((st) => {
        memoryQuarantineOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-rt-save") {
    void invoke<RoutingState>("agentos_routing_set", {
      policy: { enabled: checked("agentos-rt-enabled"),
        minSamples: routingState?.policy.minSamples ?? 3,
        demoteBelowPercent: num("agentos-rt-demote", 60) },
    }).then((st) => { routingOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-sb-save") {
    void invoke<SandboxAuditState>("agentos_sandbox_audit_set", {
      policy: { enabled: checked("agentos-sb-enabled"),
        windowHours: sandboxAuditState?.policy.windowHours ?? 24,
        maxCalls: num("agentos-sb-calls", 500),
        maxArgBytes: num("agentos-sb-bytes", 5000000),
        maxSingleArgBytes:
          sandboxAuditState?.policy.maxSingleArgBytes ?? 500000,
        failWarnPercent:
          sandboxAuditState?.policy.failWarnPercent ?? 30 },
    }).then((st) => {
      sandboxAuditOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-sb-scan") {
    void invoke<SandboxAuditState>("agentos_sandbox_audit_scan")
      .then((st) => {
        sandboxAuditOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-ct-save") {
    void invoke<ContractState>("agentos_contract_set", {
      policy: { enabled: checked("agentos-ct-enabled") },
    }).then((st) => { contractOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ct-scan") {
    void invoke<ContractState>("agentos_contract_scan",
      { goalId: selected })
      .then((st) => { contractOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ca-save") {
    void invoke<CredAnomalyState>("agentos_cred_anomaly_set", {
      policy: { enabled: checked("agentos-ca-enabled"),
        windowHours: credAnomalyState?.policy.windowHours ?? 1,
        burstMinUses: num("agentos-ca-burst", 20),
        dormantDays: num("agentos-ca-dormant", 30) },
    }).then((st) => {
      credAnomalyOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-ca-scan") {
    void invoke<CredAnomalyState>("agentos_cred_anomaly_scan")
      .then((st) => {
        credAnomalyOut = st.note; return refresh();
      }).catch(fail);
  }
});

// §20 卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-pe-add") {
    void invoke<PolicyExceptionState>(
      "agentos_policy_exception_apply", {
      action: "add", exceptionId: "",
      policyName: val("agentos-pe-name"),
      scope: val("agentos-pe-scope"),
      owner: val("agentos-pe-owner"),
      reason: val("agentos-pe-reason"),
      days: num("agentos-pe-days", 7),
    }).then((st) => {
      policyExceptionOut = st.note; return refresh();
    }).catch(fail);
  }
  const peRevoke = t.dataset.agentosPeRevoke;
  if (peRevoke) {
    void invoke<PolicyExceptionState>(
      "agentos_policy_exception_apply", {
      action: "revoke", exceptionId: peRevoke,
      policyName: "", scope: "", owner: "", reason: "",
      days: 1,
    }).then((st) => {
      policyExceptionOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-pd-save") {
    void invoke<PlanDivergenceState>(
      "agentos_plan_divergence_set", {
      policy: { enabled: checked("agentos-pd-enabled"),
        maxDivergencePercent: num("agentos-pd-max", 30) },
    }).then((st) => {
      planDivergenceOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-pd-scan") {
    void invoke<PlanDivergenceState>(
      "agentos_plan_divergence_scan", { goalId: selected })
      .then((st) => {
        planDivergenceOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-se-save") {
    void invoke<SideEffectState>("agentos_side_effect_set", {
      policy: { enabled: checked("agentos-se-enabled"),
        windowHours: sideEffectState?.policy.windowHours ?? 24 },
    }).then((st) => {
      sideEffectOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-se-scan") {
    void invoke<SideEffectState>("agentos_side_effect_scan")
      .then((st) => {
        sideEffectOut = st.note; return refresh();
      }).catch(fail);
  }
});

// 第十七轮卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-in-save") {
    void invoke<IntentState>("agentos_intent_set", {
      policy: { enabled: checked("agentos-in-enabled"),
        requireBinding: checked("agentos-in-require") },
    }).then((st) => { intentOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-in-declare") {
    void invoke<IntentState>("agentos_intent_declare", {
      action: "add", bindingId: "", goalId: selected,
      intent: val("agentos-in-intent"),
      allowedTools: [val("agentos-in-tools")],
      ttlHours: num("agentos-in-ttl", 24),
    }).then((st) => { intentOut = st.note; return refresh(); })
      .catch(fail);
  }
  const inRevoke = t.dataset.agentosInRevoke;
  if (inRevoke) {
    void invoke<IntentState>("agentos_intent_declare", {
      action: "revoke", bindingId: inRevoke, goalId: selected,
      intent: "", allowedTools: [], ttlHours: 1,
    }).then((st) => { intentOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-gh-save") {
    void invoke<GhostState>("agentos_ghost_set", {
      policy: { enabled: checked("agentos-gh-enabled"),
        idleDays: num("agentos-gh-idle", 90) },
    }).then((st) => { ghostOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-gh-cleanup") {
    void invoke<GhostState>("agentos_ghost_cleanup")
      .then((st) => { ghostOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ic-save") {
    void invoke<IncidentState>("agentos_incident_set", {
      policy: { enabled: checked("agentos-ic-enabled"),
        criticalHours: num("agentos-ic-critical", 4),
        highHours: num("agentos-ic-high", 24),
        mediumHours: incidentState?.policy.mediumHours ?? 72,
        lowHours: incidentState?.policy.lowHours ?? 168 },
    }).then((st) => { incidentOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ic-scan") {
    void invoke<IncidentState>("agentos_incident_scan")
      .then((st) => { incidentOut = st.note; return refresh(); })
      .catch(fail);
  }
  const icAck = t.dataset.agentosIcAck;
  if (icAck) {
    void invoke<IncidentState>("agentos_incident_ack",
      { sourceKey: icAck, ackedBy: "" })
      .then((st) => { incidentOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ts-save") {
    void invoke<TraceSummaryState>("agentos_trace_summary_set", {
      policy: { enabled: true,
        maxNodes: num("agentos-ts-max", 30) },
    }).then((st) => {
      traceSummaryOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-ts-generate") {
    void invoke<TraceSummaryState>(
      "agentos_trace_summary_generate", { goalId: selected })
      .then((st) => {
        traceSummaryOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-ep-save") {
    void invoke<EpistemicState>("agentos_epistemic_set", {
      policy: { enabled: checked("agentos-ep-enabled"),
        excludeNoise: checked("agentos-ep-exclude") },
    }).then((st) => {
      epistemicOut = st.note; return refresh();
    }).catch(fail);
  }
  const epFact = t.dataset.agentosEpFact;
  if (epFact) {
    void invoke<EpistemicState>("agentos_epistemic_label",
      { memoryId: epFact, label: "fact" })
      .then((st) => {
        epistemicOut = st.note; return refresh();
      }).catch(fail);
  }
  const epNoise = t.dataset.agentosEpNoise;
  if (epNoise) {
    void invoke<EpistemicState>("agentos_epistemic_label",
      { memoryId: epNoise, label: "noise" })
      .then((st) => {
        epistemicOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-pc-save") {
    void invoke<ParamContractState>("agentos_param_contract_set", {
      policy: { enabled: checked("agentos-pc-enabled"),
        useBuiltin: checked("agentos-pc-builtin") },
    }).then((st) => {
      paramContractOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-pc-upsert") {
    void invoke<ParamContractState>(
      "agentos_param_contract_upsert", {
      action: "upsert", tool: val("agentos-pc-tool"),
      contract: {
        requiredKeys: [val("agentos-pc-required")],
        forbiddenKeys: [],
        forbiddenSubstrings: [val("agentos-pc-forbidden")],
        maxArgChars: num("agentos-pc-max", 0),
        allowedValues: [] },
    }).then((st) => {
      paramContractOut = st.note; return refresh();
    }).catch(fail);
  }
  const pcDelete = t.dataset.agentosPcDelete;
  if (pcDelete) {
    void invoke<ParamContractState>(
      "agentos_param_contract_upsert", {
      action: "delete", tool: pcDelete,
      contract: { requiredKeys: [], forbiddenKeys: [],
        forbiddenSubstrings: [], maxArgChars: 0,
        allowedValues: [] },
    }).then((st) => {
      paramContractOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-rd-save") {
    void invoke<RedteamState>("agentos_redteam_set", {
      policy: { enabled: checked("agentos-rd-enabled"),
        minHitRatePercent: num("agentos-rd-min", 90) },
    }).then((st) => { redteamOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-rd-run") {
    void invoke<RedteamState>("agentos_redteam_run")
      .then((st) => { redteamOut = st.note; return refresh(); })
      .catch(fail);
  }
});

// §21 卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-sr-save") {
    void invoke<ScheduleRecheckState>(
      "agentos_schedule_recheck_set", {
      policy: { enabled: checked("agentos-sr-enabled"),
        requireIntent: checked("agentos-sr-intent") },
    }).then((st) => {
      scheduleRecheckOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-sr-scan") {
    void invoke<ScheduleRecheckState>(
      "agentos_schedule_recheck_scan")
      .then((st) => {
        scheduleRecheckOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-tr-save") {
    void invoke<TrustScoreState>("agentos_trust_score_set", {
      policy: { enabled: checked("agentos-tr-enabled"),
        minScore: num("agentos-tr-min", 400),
        windowDays: trustScoreState?.policy.windowDays ?? 30 },
    }).then((st) => {
      trustScoreOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-tr-scan") {
    void invoke<TrustScoreState>("agentos_trust_score_scan")
      .then((st) => {
        trustScoreOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-fr-save") {
    void invoke<FlightRecorderState>(
      "agentos_flight_recorder_set", {
      policy: { enabled: true,
        maxEvents: num("agentos-fr-max", 200) },
    }).then((st) => {
      flightRecorderOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-fr-export") {
    void invoke<FlightRecorderState>(
      "agentos_flight_recorder_export", { goalId: selected })
      .then((st) => {
        flightRecorderOut = st.note; return refresh();
      }).catch(fail);
  }
});

// §21 第十八轮卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-fc-save") {
    void invoke<FailClosedState>("agentos_fail_closed_set", {
      policy: { enabled: checked("agentos-fc-enabled"),
        denyOnCorruptPolicy: checked("agentos-fc-corrupt"),
        denyOnPanic: checked("agentos-fc-panic") },
    }).then((st) => { failClosedOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-fc-scan") {
    void invoke<FailClosedState>("agentos_fail_closed_scan")
      .then((st) => { failClosedOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tc-save") {
    void invoke<TrustCeilingState>("agentos_trust_ceiling_set", {
      policy: { enabled: checked("agentos-tc-enabled"),
        blockOnViolation: checked("agentos-tc-block") },
    }).then((st) => { trustCeilingOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tc-record") {
    void invoke<TrustCeilingState>("agentos_trust_ceiling_record", {
      action: "add", recordId: "",
      parentAgent: val("agentos-tc-parent"),
      childAgent: val("agentos-tc-child"),
      parentScore: num("agentos-tc-pscore", 0),
      childScore: num("agentos-tc-cscore", 0),
    }).then((st) => { trustCeilingOut = st.note; return refresh(); })
      .catch(fail);
  }
  const tcDelete = t.dataset.agentosTcDelete;
  if (tcDelete) {
    void invoke<TrustCeilingState>("agentos_trust_ceiling_record", {
      action: "delete", recordId: tcDelete, parentAgent: "",
      childAgent: "", parentScore: 0, childScore: 0,
    }).then((st) => { trustCeilingOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-se-save") {
    void invoke<SiemExportState>("agentos_siem_export_set", {
      policy: { enabled: true,
        maxEvents: num("agentos-se-max", 500),
        windowDays: num("agentos-se-days", 7),
        redact: checked("agentos-se-redact") },
    }).then((st) => { siemExportOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-se-run") {
    void invoke<SiemExportState>("agentos_siem_export_run",
      { goalId: selected })
      .then((st) => { siemExportOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-cp-save") {
    void invoke<CompliancePackState>("agentos_compliance_pack_set", {
      policy: { enabled: true,
        minEvidence: num("agentos-cp-min", 1) },
    }).then((st) => {
      compliancePackOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-cp-export") {
    void invoke<CompliancePackState>("agentos_compliance_pack_export",
      { goalId: selected })
      .then((st) => {
        compliancePackOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-ar-save") {
    void invoke<ApprovalReplayState>("agentos_approval_replay_set", {
      policy: { enabled: checked("agentos-ar-enabled"),
        remindHours: num("agentos-ar-hours", 24),
        autoExpire: checked("agentos-ar-expire") },
    }).then((st) => {
      approvalReplayOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-ar-scan") {
    void invoke<ApprovalReplayState>("agentos_approval_replay_scan",
      { goalId: selected })
      .then((st) => {
        approvalReplayOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-sh-compare") {
    void invoke<StateHistoryState>("agentos_state_history_compare", {
      goalId: selected, fromId: val("agentos-sh-from"),
      toId: val("agentos-sh-to"),
    }).then((st) => {
      stateHistoryState = st;
      stateHistoryOut = st.note;
      const el = document.getElementById("agentos-panel");
      if (el) el.innerHTML = panelHtml();
    }).catch(fail);
  }
  if (t.id === "agentos-cr-add") {
    void invoke<CompatRegistryState>(
      "agentos_compat_registry_upsert", {
      action: "add", kind: val("agentos-cr-kind"),
      name: val("agentos-cr-name"),
      version: val("agentos-cr-version"),
      compatRange: val("agentos-cr-range"),
      breaking: checked("agentos-cr-breaking"), note: "",
    }).then((st) => {
      compatRegistryOut = st.note; return refresh();
    }).catch(fail);
  }
  const crDelete = t.dataset.agentosCrDelete;
  if (crDelete) {
    void invoke<CompatRegistryState>(
      "agentos_compat_registry_upsert", {
      action: "delete", kind: "", name: crDelete, version: "",
      compatRange: "", breaking: false, note: "",
    }).then((st) => {
      compatRegistryOut = st.note; return refresh();
    }).catch(fail);
  }
});

// §22 卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-dr-save") {
    void invoke<DelegationRevokeState>(
      "agentos_delegation_revoke_set", {
      policy: { enabled: checked("agentos-dr-enabled"),
        cascadeCeiling: checked("agentos-dr-ceiling") },
    }).then((st) => {
      delegationRevokeOut = st.note; return refresh();
    }).catch(fail);
  }
  const drRevoke = t.dataset.agentosDrRevoke;
  if (drRevoke) {
    void invoke<DelegationRevokeState>(
      "agentos_delegation_revoke_run", { agent: drRevoke })
      .then((st) => {
        delegationRevokeOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-og-save") {
    void invoke<OutputGuardState>("agentos_output_guard_set", {
      policy: { enabled: checked("agentos-og-enabled"),
        effect: val("agentos-og-effect") || "redact" },
    }).then((st) => { outputGuardOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-og-test") {
    void invoke<OutputGuardState>("agentos_output_guard_test",
      { sample: val("agentos-og-sample") })
      .then((st) => {
        outputGuardState = st;
        outputGuardOut = st.findings.length
          ? `检出 ${st.findings.join("、")}，预览见卡片`
          : "样本无敏感检出";
        const el = document.getElementById("agentos-panel");
        if (el) el.innerHTML = panelHtml();
      }).catch(fail);
  }
  if (t.id === "agentos-sa-save") {
    void invoke<ShadowAgentState>("agentos_shadow_agent_set", {
      policy: { enabled: true,
        minActivity: num("agentos-sa-min", 1) },
    }).then((st) => { shadowAgentOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-sa-register-all") {
    void invoke<ShadowAgentState>("agentos_shadow_agent_register",
      { name: "" })
      .then((st) => { shadowAgentOut = st.note; return refresh(); })
      .catch(fail);
  }
  const saRegister = t.dataset.agentosSaRegister;
  if (saRegister) {
    void invoke<ShadowAgentState>("agentos_shadow_agent_register",
      { name: saRegister })
      .then((st) => { shadowAgentOut = st.note; return refresh(); })
      .catch(fail);
  }
});

// §22 第十九轮卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-tw-save") {
    void invoke<TrajectoryWatchState>("agentos_trajectory_watch_set", {
      policy: { enabled: checked("agentos-tw-enabled"),
        repeatThreshold: num("agentos-tw-threshold", 3),
        windowMinutes: num("agentos-tw-window", 60),
        blockOnLoop: checked("agentos-tw-block"),
        driftThreshold: Number(val("agentos-tw-drift")) || 0.5 },
    }).then((st) => { trajectoryWatchOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tw-scan") {
    void invoke<TrajectoryWatchState>("agentos_trajectory_watch_scan")
      .then((st) => { trajectoryWatchOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ska-save") {
    void invoke<SkillAccessState>("agentos_skill_access_set", {
      policy: { enabled: checked("agentos-ska-enabled"),
        defaultDeny: checked("agentos-ska-deny") },
    }).then((st) => { skillAccessOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ska-grant") {
    void invoke<SkillAccessState>("agentos_skill_access_grant", {
      action: "add", grantId: "", scope: val("agentos-ska-scope"),
      skill: val("agentos-ska-skill"),
      maxVersion: num("agentos-ska-maxver", 0),
    }).then((st) => { skillAccessOut = st.note; return refresh(); })
      .catch(fail);
  }
  const skaDelete = t.dataset.agentosSkaDelete;
  if (skaDelete) {
    void invoke<SkillAccessState>("agentos_skill_access_grant", {
      action: "delete", grantId: skaDelete, scope: "", skill: "",
      maxVersion: 0,
    }).then((st) => { skillAccessOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-sf-save") {
    void invoke<SnapshotForkState>("agentos_snapshot_fork_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-sf-enabled"),
        copyTodos: checked("agentos-sf-todos") },
    }).then((st) => { snapshotForkOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-sf-run") {
    void invoke<SnapshotForkState>("agentos_snapshot_fork_run", {
      goalId: selected, checkpointId: val("agentos-sf-checkpoint"),
      titleSuffix: val("agentos-sf-suffix"),
    }).then((st) => { snapshotForkOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-mt-save") {
    void invoke<MaturityState>("agentos_maturity_set", {
      policy: { enabled: true,
        targetLevel: num("agentos-mt-target", 3) },
    }).then((st) => { maturityOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-mt-export") {
    void invoke<MaturityState>("agentos_maturity_export",
      { goalId: selected })
      .then((st) => { maturityOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-rr-save") {
    void invoke<RiskRegisterState>("agentos_risk_register_set", {
      policy: { enabled: checked("agentos-rr-enabled"),
        alertOnUnmitigated: checked("agentos-rr-alert") },
    }).then((st) => { riskRegisterOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-rr-add") {
    void invoke<RiskRegisterState>("agentos_risk_register_upsert", {
      action: "add", entryId: "", title: val("agentos-rr-title"),
      severity: val("agentos-rr-severity") || "high",
      policyKey: val("agentos-rr-policy"),
      control: val("agentos-rr-control"),
    }).then((st) => { riskRegisterOut = st.note; return refresh(); })
      .catch(fail);
  }
  const rrDelete = t.dataset.agentosRrDelete;
  if (rrDelete) {
    void invoke<RiskRegisterState>("agentos_risk_register_upsert", {
      action: "delete", entryId: rrDelete, title: "",
      severity: "low", policyKey: "", control: "",
    }).then((st) => { riskRegisterOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tm-save") {
    void invoke<TimeMachineState>("agentos_time_machine_set", {
      goalId: selected,
      policy: { enabled: true,
        maxDeltaEvents: num("agentos-tm-max", 100) },
    }).then((st) => { timeMachineOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tm-replay") {
    void invoke<TimeMachineState>("agentos_time_machine_replay", {
      goalId: selected, targetSeq: num("agentos-tm-seq", 0),
    }).then((st) => {
      timeMachineState = st;
      timeMachineOut = st.note;
      const el = document.getElementById("agentos-panel");
      if (el) el.innerHTML = panelHtml();
    }).catch(fail);
  }
  if (t.id === "agentos-dg-save") {
    void invoke<DeclarationGateState>("agentos_declaration_gate_set", {
      policy: { enabled: checked("agentos-dg-enabled"),
        markers: val("agentos-dg-markers").split(/[,，]/)
          .map((m) => m.trim()).filter(Boolean),
        minChars: num("agentos-dg-min", 0) },
    }).then((st) => { declarationGateOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-dg-check") {
    void invoke<DeclarationGateState>("agentos_declaration_gate_release",
      { action: "check", holdId: "", text: val("agentos-dg-sample") })
      .then((st) => {
        declarationGateOut = st.sampleVerdict === "pass"
          ? "样本含声明标记，放行" : "样本缺声明标记，将被扣留";
        return refresh();
      }).catch(fail);
  }
  const dgRelease = t.dataset.agentosDgRelease;
  if (dgRelease) {
    void invoke<DeclarationGateState>("agentos_declaration_gate_release",
      { action: "release", holdId: dgRelease, text: "" })
      .then((st) => { declarationGateOut = st.note; return refresh(); })
      .catch(fail);
  }
  const dgDiscard = t.dataset.agentosDgDiscard;
  if (dgDiscard) {
    void invoke<DeclarationGateState>("agentos_declaration_gate_release",
      { action: "discard", holdId: dgDiscard, text: "" })
      .then((st) => { declarationGateOut = st.note; return refresh(); })
      .catch(fail);
  }
});

// §23 卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-em-save") {
    void invoke<EvidenceMemoryState>("agentos_evidence_memory_set", {
      policy: { enabled: checked("agentos-em-enabled") },
    }).then((st) => { evidenceMemoryOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-em-submit") {
    void invoke<EvidenceMemoryState>("agentos_evidence_memory_submit", {
      claim: val("agentos-em-claim"),
      scope: val("agentos-em-scope") || "episodic_local",
      sources: val("agentos-em-sources"),
      evidence: val("agentos-em-evidence"),
    }).then((st) => { evidenceMemoryOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-cpn-save") {
    void invoke<CompactionPinState>("agentos_compaction_pin_set", {
      policy: { enabled: checked("agentos-cpn-enabled"),
        maxPinnedTokens: num("agentos-cpn-budget", 4000),
        cycleThreshold: num("agentos-cpn-cycle", 3) },
    }).then((st) => { compactionPinOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-cpn-add") {
    void invoke<CompactionPinState>("agentos_compaction_pin_upsert", {
      action: "add", pinId: "", goalId: selected,
      label: val("agentos-cpn-label"),
      content: val("agentos-cpn-content"),
    }).then((st) => { compactionPinOut = st.note; return refresh(); })
      .catch(fail);
  }
  const cpnRemove = t.dataset.agentosCpnRemove;
  if (cpnRemove) {
    void invoke<CompactionPinState>("agentos_compaction_pin_upsert", {
      action: "remove", pinId: cpnRemove, goalId: "",
      label: "", content: "",
    }).then((st) => { compactionPinOut = st.note; return refresh(); })
      .catch(fail);
  }
  const cpnReacquire = t.dataset.agentosCpnReacquire;
  if (cpnReacquire) {
    void invoke<CompactionPinState>("agentos_compaction_pin_upsert", {
      action: "reacquire", pinId: cpnReacquire, goalId: "",
      label: "", content: "",
    }).then((st) => { compactionPinOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-esm-save") {
    void invoke<EscalationMemoryState>(
      "agentos_escalation_memory_set", {
      policy: { enabled: checked("agentos-esm-enabled"),
        minOverlap: num("agentos-esm-min", 1) },
    }).then((st) => { escalationMemoryOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-esm-add") {
    void invoke<EscalationMemoryState>(
      "agentos_escalation_memory_upsert", {
      action: "add", precedentId: "",
      keywords: val("agentos-esm-keywords"),
      decision: val("agentos-esm-decision") || "approve",
      reason: val("agentos-esm-reason"),
    }).then((st) => { escalationMemoryOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-esm-match") {
    void invoke<EscalationMemoryState>(
      "agentos_escalation_memory_upsert", {
      action: "match", precedentId: "",
      keywords: val("agentos-esm-title"),
      decision: "approve", reason: "",
    }).then((st) => {
      escalationMemoryState = st;
      escalationMemoryOut = st.note;
      const el = document.getElementById("agentos-panel");
      if (el) el.innerHTML = panelHtml();
    }).catch(fail);
  }
  const esmDelete = t.dataset.agentosEsmDelete;
  if (esmDelete) {
    void invoke<EscalationMemoryState>(
      "agentos_escalation_memory_upsert", {
      action: "delete", precedentId: esmDelete, keywords: "",
      decision: "approve", reason: "",
    }).then((st) => { escalationMemoryOut = st.note; return refresh(); })
      .catch(fail);
  }
});

// §23 第二十轮卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const parseHm = (id: string, d: number) => {
    const m = val(id).match(/^(\d{1,2}):(\d{2})$/);
    return m ? Number(m[1]) * 60 + Number(m[2]) : d;
  };

  if (t.id === "agentos-fcg-save") {
    void invoke<FileContentGuardState>(
      "agentos_file_content_guard_set", {
      policy: { enabled: checked("agentos-fcg-enabled"),
        action: val("agentos-fcg-action") || "warn",
        extraMarkers: val("agentos-fcg-markers").split(/[,，]/)
          .map((m) => m.trim()).filter(Boolean),
        maxScanChars: 200000 },
    }).then((st) => { fileContentGuardOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-fcg-scan") {
    void invoke<FileContentGuardState>(
      "agentos_file_content_guard_scan",
      { sample: val("agentos-fcg-sample") })
      .then((st) => { fileContentGuardOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-prov-save") {
    void invoke<ProvenanceState>("agentos_provenance_set", {
      policy: { enabled: checked("agentos-prov-enabled"),
        autoOnComplete: checked("agentos-prov-auto"),
        issuer: val("agentos-prov-issuer") || "AgentOS" },
    }).then((st) => { provenanceOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-prov-issue" || t.id === "agentos-prov-verify") {
    void invoke<ProvenanceState>("agentos_provenance_issue", {
      action: t.id === "agentos-prov-issue" ? "issue" : "verify",
      goalId: selected, title: val("agentos-prov-title"),
      content: val("agentos-prov-content"),
      model: val("agentos-prov-model"),
      humanReviewed: checked("agentos-prov-reviewed"),
    }).then((st) => { provenanceOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-icp-save") {
    void invoke<IterationCheckpointState>(
      "agentos_iteration_checkpoint_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-icp-enabled"),
        everyNCompletions: num("agentos-icp-every", 1),
        keepLast: num("agentos-icp-keep", 20) },
    }).then((st) => {
      iterationCheckpointOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-icp-now" || t.id === "agentos-icp-verify") {
    void invoke<IterationCheckpointState>(
      "agentos_iteration_checkpoint_run", {
      action: t.id === "agentos-icp-now" ? "now" : "verify",
      goalId: selected,
    }).then((st) => {
      iterationCheckpointOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-tmem-save") {
    void invoke<TeamMemoryState>("agentos_team_memory_set", {
      policy: { enabled: checked("agentos-tmem-enabled") },
    }).then((st) => { teamMemoryOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tmem-create") {
    void invoke<TeamMemoryState>("agentos_team_memory_upsert", {
      action: "create_space", spaceId: "", goalId: selected,
      name: val("agentos-tmem-name"), access: "read", content: "",
    }).then((st) => { teamMemoryOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tmem-grant" || t.id === "agentos-tmem-revoke") {
    void invoke<TeamMemoryState>("agentos_team_memory_upsert", {
      action: t.id === "agentos-tmem-grant" ? "grant" : "revoke",
      spaceId: val("agentos-tmem-space"),
      goalId: val("agentos-tmem-goal") || selected,
      name: "", access: val("agentos-tmem-access") || "read",
      content: "",
    }).then((st) => { teamMemoryOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tmem-write") {
    void invoke<TeamMemoryState>("agentos_team_memory_upsert", {
      action: "write", spaceId: val("agentos-tmem-space"),
      goalId: selected, name: "", access: "write",
      content: val("agentos-tmem-content"),
    }).then((st) => { teamMemoryOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-board-save") {
    void invoke<BoardDriftState>("agentos_board_drift_set", {
      goalId: selected,
      policy: { enabled: checked("agentos-board-enabled"),
        maxMessagesPerGoal: num("agentos-board-max", 100),
        offTopicStreakLimit: num("agentos-board-streak", 3),
        anchorKeywords: val("agentos-board-anchors").split(/[,，]/)
          .map((m) => m.trim()).filter(Boolean) },
    }).then((st) => { boardDriftOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-board-post" || t.id === "agentos-board-reset") {
    void invoke<BoardDriftState>("agentos_board_drift_post", {
      action: t.id === "agentos-board-post" ? "post" : "reset",
      goalId: selected, author: val("agentos-board-author"),
      content: val("agentos-board-content"),
    }).then((st) => { boardDriftOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tw-save") {
    void invoke<TimeWindowState>("agentos_time_window_set", {
      policy: { enabled: checked("agentos-tw-enabled"),
        tzOffsetMinutes: num("agentos-tw-tz", 480) },
    }).then((st) => { timeWindowOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tw-add") {
    void invoke<TimeWindowState>("agentos_time_window_upsert", {
      action: "add", windowId: "",
      policyKey: val("agentos-tw-key"),
      startMin: parseHm("agentos-tw-start", 540),
      endMin: parseHm("agentos-tw-end", 1080), days: 0,
    }).then((st) => { timeWindowOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tw-check") {
    const now = new Date();
    void invoke<TimeWindowState>("agentos_time_window_upsert", {
      action: "check", windowId: "",
      policyKey: val("agentos-tw-key"),
      startMin: now.getHours() * 60 + now.getMinutes(),
      endMin: 0, days: 0,
    }).then((st) => { timeWindowOut = st.note; return refresh(); })
      .catch(fail);
  }
  const twDelete = t.dataset.agentosTwDelete;
  if (twDelete) {
    void invoke<TimeWindowState>("agentos_time_window_upsert", {
      action: "delete", windowId: twDelete, policyKey: "",
      startMin: 0, endMin: 0, days: 0,
    }).then((st) => { timeWindowOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-gov-save") {
    void invoke<GovernanceSummaryState>(
      "agentos_governance_summary_set", {
      policy: { enabled: true,
        windowDays: num("agentos-gov-days", 7) },
    }).then((st) => {
      governanceSummaryOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-gov-export") {
    void invoke<GovernanceSummaryState>(
      "agentos_governance_summary_export", { goalId: selected })
      .then((st) => {
        governanceSummaryOut = st.report ?? st.note;
        return refresh();
      }).catch(fail);
  }
});

// §24 卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-gb-save") {
    void invoke<GuardrailBudgetState>(
      "agentos_guardrail_budget_set", {
      policy: { enabled: checked("agentos-gb-enabled"),
        windowDays: 30, checkLimit: num("agentos-gb-limit", 10000),
        alertPercent: num("agentos-gb-alert", 80),
        costPerCheck: 0.001,
        blockWhenExceeded: checked("agentos-gb-block") },
    }).then((st) => { guardrailBudgetOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-gb-reset") {
    void invoke<GuardrailBudgetState>(
      "agentos_guardrail_budget_reset")
      .then((st) => { guardrailBudgetOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-fc-save") {
    void invoke<FailureClusterState>(
      "agentos_failure_cluster_set", {
      policy: { enabled: checked("agentos-fc-enabled"),
        minOccurrences: num("agentos-fc-min", 2) },
    }).then((st) => { failureClusterOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-fc-run") {
    void invoke<FailureClusterState>("agentos_failure_cluster_run")
      .then((st) => { failureClusterOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-pc-save") {
    void invoke<PolicyConflictState>(
      "agentos_policy_conflict_set", {
      policy: { enabled: checked("agentos-pc-enabled") },
    }).then((st) => { policyConflictOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-pc-scan") {
    void invoke<PolicyConflictState>(
      "agentos_policy_conflict_scan", { goalId: selected })
      .then((st) => { policyConflictOut = st.note; return refresh(); })
      .catch(fail);
  }
});

// §24 剩余七项卡片处理（第二十一轮）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-ds-save") {
    void invoke<DeferredScheduleState>(
      "agentos_deferred_schedule_set", {
      policy: { enabled: checked("agentos-ds-enabled"),
        startMin: num("agentos-ds-start", 0),
        endMin: num("agentos-ds-end", 360),
        discountPercent: num("agentos-ds-discount", 50),
        tzOffsetMin: 480, maxDelayHours: 24 },
    }).then((st) => { deferredScheduleOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ds-enqueue") {
    void invoke<DeferredScheduleState>(
      "agentos_deferred_schedule_action", {
      action: "enqueue", goalId: selected,
      title: val("agentos-ds-title"),
      estCost: num("agentos-ds-cost", 0),
      urgent: checked("agentos-ds-urgent"),
    }).then((st) => { deferredScheduleOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ds-release") {
    void invoke<DeferredScheduleState>(
      "agentos_deferred_schedule_action", {
      action: "release", goalId: selected, title: "",
      estCost: 0, urgent: false,
    }).then((st) => { deferredScheduleOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-at-save") {
    void invoke<AuditTraceState>("agentos_audit_trace_set", {
      policy: { enabled: checked("agentos-at-enabled"),
        lookbackDays: 30 },
    }).then((st) => { auditTraceOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-at-locate") {
    void invoke<AuditTraceState>("agentos_audit_trace_locate", {
      query: val("agentos-at-query"),
    }).then((st) => {
      auditTraceState = st; auditTraceOut = st.note;
      const el = document.getElementById("agentos-panel");
      if (el) el.innerHTML = panelHtml();
    }).catch(fail);
  }
  if (t.id === "agentos-cp-save") {
    void invoke<ContextPackageState>(
      "agentos_context_package_set", {
      policy: { enabled: checked("agentos-cp-enabled"),
        includeTodos: checked("agentos-cp-todos"),
        includeMemories: checked("agentos-cp-memories"),
        maxItems: 200 },
    }).then((st) => { contextPackageOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-cp-export") {
    void invoke<ContextPackageState>(
      "agentos_context_package_transfer", {
      action: "export", goalId: selected, packageJson: "",
    }).then((st) => {
      contextPackageOut = st.packageJson || st.note;
      return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-cp-import") {
    void invoke<ContextPackageState>(
      "agentos_context_package_transfer", {
      action: "import", goalId: selected,
      packageJson: val("agentos-cp-json"),
    }).then((st) => { contextPackageOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-si-save") {
    void invoke<SemanticIntentState>(
      "agentos_semantic_intent_set", {
      policy: { enabled: checked("agentos-si-enabled"),
        action: val("agentos-si-action") || "warn",
        threshold: num("agentos-si-threshold", 2),
        blockedIntents: val("agentos-si-blocked")
          .split(/[,，]/).map((x) => x.trim()).filter(Boolean) },
    }).then((st) => { semanticIntentOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-si-scan") {
    void invoke<SemanticIntentState>(
      "agentos_semantic_intent_scan", {
      sample: val("agentos-si-sample"),
    }).then((st) => { semanticIntentOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-cf-register") {
    void invoke<CodedFunctionState>(
      "agentos_coded_function_set", {
      name: val("agentos-cf-name"),
      language: val("agentos-cf-lang") || "rust",
      signature: val("agentos-cf-signature"),
      body: val("agentos-cf-body"), description: "",
      enabled: true,
    }).then((st) => { codedFunctionOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-cf-invoke") {
    void invoke<CodedFunctionState>(
      "agentos_coded_function_invoke", {
      name: val("agentos-cf-name"),
      argsJson: val("agentos-cf-args"),
    }).then((st) => { codedFunctionOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ms-save") {
    void invoke<MemorySpaceSummaryState>(
      "agentos_memory_space_summary_set", {
      policy: { enabled: checked("agentos-ms-enabled"),
        thresholdChars: num("agentos-ms-threshold", 2000),
        summaryChars: num("agentos-ms-chars", 400) },
    }).then((st) => {
      memorySpaceSummaryOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-ms-run") {
    void invoke<MemorySpaceSummaryState>(
      "agentos_memory_space_summary_run")
      .then((st) => {
        memorySpaceSummaryOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-gt-save") {
    void invoke<GuardrailTimelineState>(
      "agentos_guardrail_timeline_set", {
      policy: { enabled: checked("agentos-gt-enabled"),
        limit: 100, sessionGapMin: num("agentos-gt-gap", 30) },
    }).then((st) => {
      guardrailTimelineOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-gt-export") {
    void invoke<GuardrailTimelineState>(
      "agentos_guardrail_timeline_export", { goalId: selected })
      .then((st) => {
        guardrailTimelineOut = st.report || st.note;
        return refresh();
      }).catch(fail);
  }
});

// §25 三项卡片处理（第二十一轮）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-te-save") {
    void invoke<TraceEvalState>("agentos_trace_eval_set", {
      policy: { enabled: checked("agentos-te-enabled"),
        passScore: num("agentos-te-pass", 0.7) },
    }).then((st) => { traceEvalOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-te-run") {
    void invoke<TraceEvalState>("agentos_trace_eval_run",
      { goalId: selected })
      .then((st) => { traceEvalOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-ce-save") {
    void invoke<CostEfficiencyState>(
      "agentos_cost_efficiency_set", {
      policy: { enabled: checked("agentos-ce-enabled"),
        baselineCost: num("agentos-ce-baseline", 1) },
    }).then((st) => {
      costEfficiencyOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-ce-run") {
    void invoke<CostEfficiencyState>(
      "agentos_cost_efficiency_run", { goalId: selected })
      .then((st) => {
        costEfficiencyOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-sg-save") {
    void invoke<StatefulGuardState>(
      "agentos_stateful_guard_set", {
      policy: { enabled: checked("agentos-sg-enabled"),
        action: val("agentos-sg-action") || "warn",
        windowMin: num("agentos-sg-window", 30),
        riskThreshold: num("agentos-sg-threshold", 10) },
    }).then((st) => {
      statefulGuardOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-sg-scan") {
    void invoke<StatefulGuardState>("agentos_stateful_guard_scan")
      .then((st) => {
        statefulGuardOut = st.note; return refresh();
      }).catch(fail);
  }
});

// §25 候选 4-10 七项卡片处理（第二十二轮）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-mroute-save") {
    void invoke<ModelRouteState>("agentos_model_route_set", {
      policy: { enabled: checked("agentos-mroute-enabled"),
        cheapRate: modelRouteState?.policy.cheapRate ?? 0.001,
        standardRate: modelRouteState?.policy.standardRate ?? 0.005,
        premiumRate: modelRouteState?.policy.premiumRate ?? 0.02,
        qualityFloor: num("agentos-mroute-quality", 0.6),
        budgetUsd: num("agentos-mroute-budget", 0) },
    }).then((st) => { modelRouteOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-mroute-run") {
    void invoke<ModelRouteState>("agentos_model_route_recommend",
      { goalId: selected })
      .then((st) => { modelRouteOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tstash-save") {
    void invoke<ToolStashState>("agentos_tool_stash_set", {
      policy: { enabled: checked("agentos-tstash-enabled"),
        thresholdChars: num("agentos-tstash-threshold", 8000),
        previewChars: num("agentos-tstash-preview", 800),
        keepLast: num("agentos-tstash-keep", 50) },
    }).then((st) => { toolStashOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-tstash-put") {
    void invoke<ToolStashState>("agentos_tool_stash_put", {
      tool: val("agentos-tstash-tool") || "manual",
      content: val("agentos-tstash-content"),
    }).then((st) => {
      toolStashOut = st.lastPreview || st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-pver-save") {
    void invoke<PromptVersionState>("agentos_prompt_version_set", {
      policy: { enabled: checked("agentos-pver-enabled"),
        minNodes: num("agentos-pver-min", 2) },
    }).then((st) => { promptVersionOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-pver-scan") {
    void invoke<PromptVersionState>("agentos_prompt_version_scan")
      .then((st) => { promptVersionOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-fimpact-save") {
    void invoke<FailureImpactState>("agentos_failure_impact_set", {
      policy: { enabled: checked("agentos-fimpact-enabled") },
    }).then((st) => { failureImpactOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-fimpact-run") {
    void invoke<FailureImpactState>("agentos_failure_impact_run",
      { goalId: selected })
      .then((st) => { failureImpactOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-gwbud-save") {
    void invoke<GatewayBudgetState>("agentos_gateway_budget_set", {
      policy: { enabled: checked("agentos-gwbud-enabled"),
        limitUsd: num("agentos-gwbud-limit", 50),
        windowDays: num("agentos-gwbud-days", 30),
        perProviderLimitUsd: num("agentos-gwbud-per", 0) },
    }).then((st) => { gatewayBudgetOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-gwbud-check") {
    void invoke<GatewayBudgetState>("agentos_gateway_budget_check")
      .then((st) => { gatewayBudgetOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-dcopy-save") {
    void invoke<DerivedCopyState>("agentos_derived_copy_set", {
      policy: { enabled: checked("agentos-dcopy-enabled"),
        retentionDays: num("agentos-dcopy-days", 90),
        autoRedact: checked("agentos-dcopy-redact"),
        pruneExpired: checked("agentos-dcopy-prune") },
    }).then((st) => { derivedCopyOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-dcopy-run") {
    void invoke<DerivedCopyState>("agentos_derived_copy_run")
      .then((st) => { derivedCopyOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-calert-save") {
    void invoke<CostAlertState>("agentos_cost_alert_set", {
      policy: { enabled: checked("agentos-calert-enabled"),
        windowHours: num("agentos-calert-hours", 24),
        thresholdUsd: num("agentos-calert-threshold", 10),
        warnPercent: num("agentos-calert-warn", 80) },
    }).then((st) => { costAlertOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-calert-check") {
    void invoke<CostAlertState>("agentos_cost_alert_check")
      .then((st) => { costAlertOut = st.note; return refresh(); })
      .catch(fail);
  }
});

// §26 三项卡片处理（第二十二轮）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };

  if (t.id === "agentos-gcov-save") {
    void invoke<GuardrailCoverageState>(
      "agentos_guardrail_coverage_set", {
      policy: { enabled: checked("agentos-gcov-enabled") },
    }).then((st) => {
      guardrailCoverageOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-gcov-apply") {
    void invoke<GuardrailCoverageState>(
      "agentos_guardrail_coverage_apply")
      .then((st) => {
        guardrailCoverageOut = st.note; return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-skscan-save") {
    void invoke<SkillScanState>("agentos_skill_scan_set", {
      policy: { enabled: checked("agentos-skscan-enabled"),
        quarantineThreshold: num("agentos-skscan-threshold", 6),
        autoQuarantine: checked("agentos-skscan-auto") },
    }).then((st) => { skillScanOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-skscan-run") {
    void invoke<SkillScanState>("agentos_skill_scan_run")
      .then((st) => { skillScanOut = st.note; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-decmem-save") {
    void invoke<DecisionMemoryState>(
      "agentos_decision_memory_set", {
      policy: { enabled: checked("agentos-decmem-enabled") },
    }).then((st) => {
      decisionMemoryOut = st.note; return refresh();
    }).catch(fail);
  }
  if (t.id === "agentos-decmem-record") {
    void invoke<DecisionMemoryState>(
      "agentos_decision_memory_record", {
      goalId: selected,
      title: val("agentos-decmem-title"),
      decision: val("agentos-decmem-decision"),
      rationale: val("agentos-decmem-rationale"),
      alternatives: val("agentos-decmem-alt"),
      supersedes: val("agentos-decmem-supersedes"),
    }).then((st) => {
      decisionMemoryOut = st.note; return refresh();
    }).catch(fail);
  }
});

// §26/§27 卡片处理（第二十三轮补齐 + 第二十四轮）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const done = (set: (n: string) => void) =>
    (st: { note: string }) => { set(st.note); return refresh(); };

  if (t.id === "agentos-anomaly-save") {
    void invoke<AnomalyState>("agentos_anomaly_detect_set", {
      policy: { enabled: checked("agentos-anomaly-enabled"),
        loopThreshold: num("agentos-anomaly-loop", 5),
        burstThreshold: num("agentos-anomaly-burst", 100),
        alertThreshold: num("agentos-anomaly-alert", 60) },
    }).then(done((n) => { anomalyOut = n; })).catch(fail);
  }
  if (t.id === "agentos-anomaly-scan") {
    void invoke<AnomalyState>("agentos_anomaly_detect_scan")
      .then(done((n) => { anomalyOut = n; })).catch(fail);
  }
  if (t.id === "agentos-polver-save") {
    void invoke<PolicyVersionState>("agentos_policy_version_set", {
      policy: { enabled: checked("agentos-polver-enabled") },
    }).then(done((n) => { policyVersionOut = n; })).catch(fail);
  }
  if (t.id === "agentos-polver-snapshot") {
    void invoke<PolicyVersionState>("agentos_policy_version_snapshot", {
      changedBy: val("agentos-polver-by") || "human",
      changeNote: val("agentos-polver-note"),
    }).then(done((n) => { policyVersionOut = n; })).catch(fail);
  }
  if (t.id === "agentos-mval-save") {
    void invoke<ModelValidationState>("agentos_model_validation_set", {
      policy: { enabled: checked("agentos-mval-enabled"),
        requireAll: checked("agentos-mval-all") },
    }).then(done((n) => { modelValidationOut = n; })).catch(fail);
  }
  if (t.id === "agentos-mval-register") {
    void invoke<ModelValidationState>(
      "agentos_model_validation_register", {
      modelName: val("agentos-mval-name"),
      provider: val("agentos-mval-provider"),
      connection: checked("agentos-mval-conn"),
      streaming: checked("agentos-mval-stream"),
      toolCall: checked("agentos-mval-tool"),
      structuredOutput: checked("agentos-mval-struct"),
    }).then(done((n) => { modelValidationOut = n; })).catch(fail);
  }
  if (t.id === "agentos-relay-save") {
    void invoke<RelayState>("agentos_relay_context_set", {
      policy: { enabled: checked("agentos-relay-enabled"),
        maxLegs: num("agentos-relay-maxlegs", 5) },
    }).then(done((n) => { relayOut = n; })).catch(fail);
  }
  if (t.id === "agentos-relay-advance") {
    void invoke<RelayState>("agentos_relay_context_advance", {
      goalId: selected, summary: val("agentos-relay-summary"),
      score: num("agentos-relay-score", 0),
    }).then(done((n) => { relayOut = n; })).catch(fail);
  }
  if (t.id === "agentos-wmark-save") {
    void invoke<WatermarkState>("agentos_watermark_set", {
      policy: { enabled: checked("agentos-wmark-enabled"),
        euResidency: checked("agentos-wmark-eu") },
    }).then(done((n) => { watermarkOut = n; })).catch(fail);
  }
  if (t.id === "agentos-wmark-register") {
    void invoke<WatermarkState>("agentos_watermark_register", {
      artifactId: val("agentos-wmark-artifact"),
      provider: val("agentos-wmark-provider"),
      watermarkSupported: checked("agentos-wmark-supported"),
      label: val("agentos-wmark-label"),
      region: val("agentos-wmark-region"),
    }).then(done((n) => { watermarkOut = n; })).catch(fail);
  }
  if (t.id === "agentos-subthread-save") {
    void invoke<SubagentThreadState>("agentos_subagent_thread_set", {
      policy: { enabled: checked("agentos-subthread-enabled"),
        staleHours: num("agentos-subthread-stale", 24) },
    }).then(done((n) => { subagentThreadOut = n; })).catch(fail);
  }
  if (t.id === "agentos-subthread-create") {
    void invoke<SubagentThreadState>("agentos_subagent_thread_manage", {
      threadId: "", goalId: selected,
      title: val("agentos-subthread-title"),
      assignee: val("agentos-subthread-assignee"),
      action: "create", report: "",
    }).then(done((n) => { subagentThreadOut = n; })).catch(fail);
  }
  if (t.id === "agentos-subthread-manage") {
    void invoke<SubagentThreadState>("agentos_subagent_thread_manage", {
      threadId: val("agentos-subthread-id"), goalId: selected,
      title: "", assignee: "",
      action: val("agentos-subthread-action") || "followup",
      report: val("agentos-subthread-report"),
    }).then(done((n) => { subagentThreadOut = n; })).catch(fail);
  }
  if (t.id === "agentos-floop-save") {
    void invoke<FeedbackLoopState>("agentos_feedback_loop_set", {
      policy: { enabled: checked("agentos-floop-enabled"),
        minOccurrences: num("agentos-floop-min", 2) },
    }).then(done((n) => { feedbackLoopOut = n; })).catch(fail);
  }
  if (t.id === "agentos-floop-generate") {
    void invoke<FeedbackLoopState>("agentos_feedback_loop_run", {
      itemId: "", nextStatus: "", changeRef: "", retestResult: "",
    }).then(done((n) => { feedbackLoopOut = n; })).catch(fail);
  }
  if (t.id === "agentos-floop-advance") {
    void invoke<FeedbackLoopState>("agentos_feedback_loop_run", {
      itemId: val("agentos-floop-id"),
      nextStatus: val("agentos-floop-next"),
      changeRef: val("agentos-floop-change"),
      retestResult: val("agentos-floop-retest"),
    }).then(done((n) => { feedbackLoopOut = n; })).catch(fail);
  }
  if (t.id === "agentos-oeval-save") {
    void invoke<OutcomeEvalState>("agentos_outcome_eval_set", {
      policy: { enabled: checked("agentos-oeval-enabled"),
        maxRounds: num("agentos-oeval-rounds", 3) },
    }).then(done((n) => { outcomeEvalOut = n; })).catch(fail);
  }
  if (t.id === "agentos-oeval-run") {
    void invoke<OutcomeEvalState>("agentos_outcome_eval_run", {
      artifactId: val("agentos-oeval-artifact"),
      content: val("agentos-oeval-content"),
      required: val("agentos-oeval-required"),
      forbidden: val("agentos-oeval-forbidden"),
    }).then(done((n) => { outcomeEvalOut = n; })).catch(fail);
  }
  if (t.id === "agentos-mdep-save") {
    void invoke<ModelDeprecationState>(
      "agentos_model_deprecation_set", {
      policy: { enabled: checked("agentos-mdep-enabled"),
        warnDays: num("agentos-mdep-warn", 30) },
    }).then(done((n) => { modelDeprecationOut = n; })).catch(fail);
  }
  if (t.id === "agentos-mdep-register") {
    void invoke<ModelDeprecationState>(
      "agentos_model_deprecation_register", {
      modelName: val("agentos-mdep-name"),
      provider: val("agentos-mdep-provider"),
      replacement: val("agentos-mdep-replacement"),
      retireInDays: num("agentos-mdep-days", 30),
    }).then(done((n) => { modelDeprecationOut = n; })).catch(fail);
  }
  if (t.id === "agentos-twait-save") {
    void invoke<TeamWaitState>("agentos_team_wait_set", {
      policy: { enabled: checked("agentos-twait-enabled"),
        revisionWarnPercent: num("agentos-twait-warn", 30) },
    }).then(done((n) => { teamWaitOut = n; })).catch(fail);
  }
  if (t.id === "agentos-twait-scan") {
    void invoke<TeamWaitState>("agentos_team_wait_scan")
      .then(done((n) => { teamWaitOut = n; })).catch(fail);
  }

  // 第二十四轮（§27 候选 4-10）
  if (t.id === "agentos-idsc-save") {
    void invoke<IdentityScopeState>("agentos_identity_scope_set", {
      policy: { enabled: checked("agentos-idsc-enabled"),
        denyUnknown: checked("agentos-idsc-deny") },
    }).then(done((n) => { identityScopeOut = n; })).catch(fail);
  }
  if (t.id === "agentos-idsc-register") {
    void invoke<IdentityScopeState>("agentos_identity_scope_manage", {
      action: "register", agentId: val("agentos-idsc-agent"),
      actorKind: val("agentos-idsc-kind") || "agent",
      scopes: val("agentos-idsc-scopes"),
      owner: val("agentos-idsc-owner"),
      auditAction: "", wantedScope: "",
    }).then(done((n) => { identityScopeOut = n; })).catch(fail);
  }
  if (t.id === "agentos-idsc-audit") {
    void invoke<IdentityScopeState>("agentos_identity_scope_manage", {
      action: "audit", agentId: val("agentos-idsc-agent"),
      actorKind: "", scopes: "", owner: "",
      auditAction: val("agentos-idsc-action"),
      wantedScope: val("agentos-idsc-wanted"),
    }).then(done((n) => { identityScopeOut = n; })).catch(fail);
  }
  if (t.id === "agentos-rtsched-save") {
    void invoke<RedteamScheduleState>("agentos_redteam_schedule_set", {
      policy: { enabled: checked("agentos-rtsched-enabled"),
        intervalHours: num("agentos-rtsched-interval", 24),
        dropAlertPercent: num("agentos-rtsched-drop", 10) },
    }).then(done((n) => { redteamScheduleOut = n; })).catch(fail);
  }
  if (t.id === "agentos-rtsched-run" || t.id === "agentos-rtsched-force") {
    void invoke<RedteamScheduleState>("agentos_redteam_schedule_run", {
      force: t.id === "agentos-rtsched-force",
    }).then(done((n) => { redteamScheduleOut = n; })).catch(fail);
  }
  if (t.id === "agentos-rdown-save") {
    void invoke<ReviewerDownState>("agentos_reviewer_down_set", {
      policy: { enabled: checked("agentos-rdown-enabled"),
        mode: val("agentos-rdown-mode") || "stop_high",
        highRiskTools: val("agentos-rdown-tools"),
        staleMinutes: num("agentos-rdown-stale", 30) },
    }).then(done((n) => { reviewerDownOut = n; })).catch(fail);
  }
  if (t.id === "agentos-rdown-ok" || t.id === "agentos-rdown-bad") {
    void invoke<ReviewerDownState>("agentos_reviewer_down_probe", {
      reachable: t.id === "agentos-rdown-ok", detail: "桌面登记",
    }).then(done((n) => { reviewerDownOut = n; })).catch(fail);
  }
  if (t.id === "agentos-fcost-save") {
    void invoke<FullCostState>("agentos_full_cost_set", {
      policy: { enabled: checked("agentos-fcost-enabled"),
        sessionBudgetUsd: num("agentos-fcost-session", 5),
        monthlyBudgetUsd: num("agentos-fcost-monthly", 100),
        memoryUnitUsd: fullCostState?.policy.memoryUnitUsd ?? 0.001,
        guardrailUnitUsd:
          fullCostState?.policy.guardrailUnitUsd ?? 0.0005,
        warnPercent: num("agentos-fcost-warn", 80),
        blockOnMonthly: checked("agentos-fcost-block") },
    }).then(done((n) => { fullCostOut = n; })).catch(fail);
  }
  if (t.id === "agentos-fcost-check") {
    void invoke<FullCostState>("agentos_full_cost_check")
      .then(done((n) => { fullCostOut = n; })).catch(fail);
  }
  if (t.id === "agentos-skwf-save") {
    void invoke<SkillWorkflowState>("agentos_skill_workflow_set", {
      policy: { enabled: checked("agentos-skwf-enabled") },
    }).then(done((n) => { skillWorkflowOut = n; })).catch(fail);
  }
  if (t.id === "agentos-skwf-bind") {
    void invoke<SkillWorkflowState>("agentos_skill_workflow_manage", {
      action: "bind", skillName: val("agentos-skwf-skill"),
      workflowName: val("agentos-skwf-name"),
      triggers: val("agentos-skwf-triggers"),
      steps: val("agentos-skwf-steps").split(/[;；]/).join("\n"),
      input: "",
    }).then(done((n) => { skillWorkflowOut = n; })).catch(fail);
  }
  if (t.id === "agentos-skwf-run") {
    void invoke<SkillWorkflowState>("agentos_skill_workflow_manage", {
      action: "run", skillName: val("agentos-skwf-skill"),
      workflowName: "", triggers: "", steps: "",
      input: val("agentos-skwf-input"),
    }).then(done((n) => { skillWorkflowOut = n; })).catch(fail);
  }
  if (t.id === "agentos-fins-save") {
    void invoke<FailureInsightState>("agentos_failure_insight_set", {
      policy: { enabled: checked("agentos-fins-enabled"),
        minCount: num("agentos-fins-min", 2) },
    }).then(done((n) => { failureInsightOut = n; })).catch(fail);
  }
  if (t.id === "agentos-fins-snapshot") {
    void invoke<FailureInsightState>("agentos_failure_insight_snapshot", {
      changeRef: val("agentos-fins-change"),
    }).then(done((n) => { failureInsightOut = n; })).catch(fail);
  }
  if (t.id === "agentos-sbox-save") {
    void invoke<SandboxBoundaryState>("agentos_sandbox_boundary_set", {
      policy: { enabled: checked("agentos-sbox-enabled"),
        mode: val("agentos-sbox-mode") || "block" },
    }).then(done((n) => { sandboxBoundaryOut = n; })).catch(fail);
  }
  if (t.id === "agentos-sbox-register") {
    void invoke<SandboxBoundaryState>(
      "agentos_sandbox_boundary_register", {
      agentId: val("agentos-sbox-agent"),
      allowedPaths: val("agentos-sbox-paths"),
      allowedHosts: val("agentos-sbox-hosts"),
      allowedTools: val("agentos-sbox-tools"),
    }).then(done((n) => { sandboxBoundaryOut = n; })).catch(fail);
  }
});

// §28 三项卡片处理（第二十四轮续）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const done = (set: (n: string) => void) =>
    (st: { note: string }) => { set(st.note); return refresh(); };
  if (t.id === "agentos-susp-save") {
    void invoke<ServiceSuspendState>("agentos_service_suspend_set", {
      policy: { enabled: checked("agentos-susp-enabled") },
    }).then(done((n) => { serviceSuspendOut = n; })).catch(fail);
  }
  if (t.id === "agentos-susp-pause" || t.id === "agentos-susp-resume") {
    void invoke<ServiceSuspendState>("agentos_service_suspend_manage", {
      service: val("agentos-susp-service"),
      kind: val("agentos-susp-kind") || "tool",
      suspended: t.id === "agentos-susp-pause",
      reason: val("agentos-susp-reason"),
    }).then(done((n) => { serviceSuspendOut = n; })).catch(fail);
  }
  if (t.id === "agentos-rconf-save") {
    void invoke<RuleConflictState>("agentos_rule_conflict_set", {
      policy: { enabled: checked("agentos-rconf-enabled") },
    }).then(done((n) => { ruleConflictOut = n; })).catch(fail);
  }
  if (t.id === "agentos-rconf-check") {
    void invoke<RuleConflictState>("agentos_rule_conflict_check", {
      rules: val("agentos-rconf-rules"),
    }).then(done((n) => { ruleConflictOut = n; })).catch(fail);
  }
});

// §28 成本归因卡片处理
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const done = (set: (n: string) => void) =>
    (st: { note: string }) => { set(st.note); return refresh(); };

  if (t.id === "agentos-cattr-save") {
    void invoke<CostAttributionState>("agentos_cost_attribution_set", {
      policy: { enabled: checked("agentos-cattr-enabled"),
        warnCostPerSuccessUsd: num("agentos-cattr-warn", 1) },
    }).then(done((n) => { costAttributionOut = n; })).catch(fail);
  }
  if (t.id === "agentos-cattr-scan") {
    void invoke<CostAttributionState>("agentos_cost_attribution_scan")
      .then(done((n) => { costAttributionOut = n; })).catch(fail);
  }
});

// §28 剩余七项卡片处理（第二十五轮）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const done = (set: (n: string) => void) =>
    (st: { note: string }) => { set(st.note); return refresh(); };

  if (t.id === "agentos-egov-save") {
    void invoke<EventGovState>("agentos_event_governance_set", {
      policy: { enabled: checked("agentos-egov-enabled") },
    }).then(done((n) => { eventGovOut = n; })).catch(fail);
  }
  if (t.id === "agentos-egov-register" || t.id === "agentos-egov-trigger") {
    void invoke<EventGovState>("agentos_event_governance_manage", {
      action: t.id === "agentos-egov-register" ? "register" : "trigger",
      name: val("agentos-egov-name"),
      triggerKind: val("agentos-egov-kind") || "status_change",
      pattern: val("agentos-egov-pattern"),
      steps: val("agentos-egov-steps"),
      payload: val("agentos-egov-payload"),
    }).then(done((n) => { eventGovOut = n; })).catch(fail);
  }
  if (t.id === "agentos-mrbac-save") {
    void invoke<MemoryRbacState>("agentos_memory_rbac_set", {
      policy: { enabled: checked("agentos-mrbac-enabled") },
    }).then(done((n) => { memoryRbacOut = n; })).catch(fail);
  }
  if (t.id === "agentos-mrbac-register" || t.id === "agentos-mrbac-grant"
      || t.id === "agentos-mrbac-check") {
    void invoke<MemoryRbacState>("agentos_memory_rbac_manage", {
      action: t.id === "agentos-mrbac-register" ? "register_space"
        : t.id === "agentos-mrbac-grant" ? "grant" : "check",
      space: val("agentos-mrbac-space"),
      kind: val("agentos-mrbac-kind") || "personal",
      owner: val("agentos-mrbac-owner"),
      principal: val("agentos-mrbac-principal"),
      role: val("agentos-mrbac-role"),
      op: val("agentos-mrbac-op") || "read",
    }).then(done((n) => { memoryRbacOut = n; })).catch(fail);
  }
  if (t.id === "agentos-ops-save") {
    void invoke<OpsIncidentState>("agentos_ops_incident_set", {
      policy: { enabled: checked("agentos-ops-enabled"),
        windowHours: num("agentos-ops-window", 24),
        pushChannel: val("agentos-ops-channel") },
    }).then(done((n) => { opsIncidentOut = n; })).catch(fail);
  }
  if (t.id === "agentos-ops-generate") {
    void invoke<OpsIncidentState>("agentos_ops_incident_generate")
      .then(done((n) => { opsIncidentOut = n; })).catch(fail);
  }
  if (t.id === "agentos-gscope-save") {
    void invoke<GuardrailScopeState>("agentos_guardrail_scope_set", {
      policy: { enabled: checked("agentos-gscope-enabled") },
    }).then(done((n) => { guardrailScopeOut = n; })).catch(fail);
  }
  if (t.id === "agentos-gscope-register" || t.id === "agentos-gscope-check") {
    void invoke<GuardrailScopeState>("agentos_guardrail_scope_manage", {
      action: t.id === "agentos-gscope-register" ? "register" : "check",
      name: val("agentos-gscope-name"),
      category: val("agentos-gscope-category"),
      scope: val("agentos-gscope-scope") || "text",
      payloadKind: val("agentos-gscope-kind") || "text",
    }).then(done((n) => { guardrailScopeOut = n; })).catch(fail);
  }
  if (t.id === "agentos-l7-save") {
    void invoke<ToolL7State>("agentos_tool_l7_set", {
      policy: { enabled: checked("agentos-l7-enabled") },
    }).then(done((n) => { toolL7Out = n; })).catch(fail);
  }
  if (t.id === "agentos-l7-register") {
    void invoke<ToolL7State>("agentos_tool_l7_register", {
      tool: val("agentos-l7-tool"),
      denyParams: val("agentos-l7-deny"),
      allowedDomains: val("agentos-l7-domains"),
      ratePerMinute: num("agentos-l7-rate", 0),
    }).then(done((n) => { toolL7Out = n; })).catch(fail);
  }
  if (t.id === "agentos-atl-save") {
    void invoke<AuditTraceLinkState>("agentos_audit_trace_link_set", {
      policy: { enabled: checked("agentos-atl-enabled"),
        windowMinutes: num("agentos-atl-window", 10) },
    }).then(done((n) => { auditTraceLinkOut = n; })).catch(fail);
  }
  if (t.id === "agentos-atl-locate") {
    void invoke<AuditTraceLinkState>("agentos_audit_trace_link_locate", {
      query: val("agentos-atl-query"),
    }).then(done((n) => { auditTraceLinkOut = n; })).catch(fail);
  }
  if (t.id === "agentos-tattr-save") {
    void invoke<TokenAttributionState>("agentos_token_attribution_set", {
      policy: { enabled: checked("agentos-tattr-enabled"),
        warnSharePercent: num("agentos-tattr-warn", 40) },
    }).then(done((n) => { tokenAttributionOut = n; })).catch(fail);
  }
  if (t.id === "agentos-tattr-scan") {
    void invoke<TokenAttributionState>("agentos_token_attribution_scan")
      .then(done((n) => { tokenAttributionOut = n; })).catch(fail);
  }
});

// §29 三项卡片处理（第二十五轮续）
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const checked = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.checked ?? false;
  const num = (id: string, d: number) => Number(val(id)) || d;
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const done = (set: (n: string) => void) =>
    (st: { note: string }) => { set(st.note); return refresh(); };

  if (t.id === "agentos-dry-save") {
    void invoke<PolicyDryrunState>("agentos_policy_dryrun_set", {
      policy: { enabled: checked("agentos-dry-enabled"),
        sampleLimit: num("agentos-dry-sample", 200) },
    }).then(done((n) => { policyDryrunOut = n; })).catch(fail);
  }
  if (t.id === "agentos-dry-register" || t.id === "agentos-dry-simulate"
      || t.id === "agentos-dry-promote") {
    void invoke<PolicyDryrunState>("agentos_policy_dryrun_manage", {
      action: t.id === "agentos-dry-register" ? "register"
        : t.id === "agentos-dry-simulate" ? "simulate" : "promote",
      name: val("agentos-dry-name"),
      toolPattern: val("agentos-dry-pattern"),
      denyKeywords: val("agentos-dry-keywords"),
    }).then(done((n) => { policyDryrunOut = n; })).catch(fail);
  }
  if (t.id === "agentos-dev-save") {
    void invoke<DeviationState>("agentos_deviation_disclosure_set", {
      policy: { enabled: checked("agentos-dev-enabled") },
    }).then(done((n) => { deviationOut = n; })).catch(fail);
  }
  if (t.id === "agentos-dev-scan") {
    void invoke<DeviationState>("agentos_deviation_disclosure_scan")
      .then(done((n) => { deviationOut = n; })).catch(fail);
  }
  if (t.id === "agentos-mcpd-save") {
    void invoke<McpDomainState>("agentos_mcp_domain_set", {
      policy: { enabled: checked("agentos-mcpd-enabled") },
    }).then(done((n) => { mcpDomainOut = n; })).catch(fail);
  }
  if (t.id === "agentos-mcpd-register" || t.id === "agentos-mcpd-grant"
      || t.id === "agentos-mcpd-check") {
    void invoke<McpDomainState>("agentos_mcp_domain_manage", {
      action: t.id === "agentos-mcpd-register" ? "register"
        : t.id === "agentos-mcpd-grant" ? "grant" : "check",
      server: val("agentos-mcpd-server"),
      domain: val("agentos-mcpd-domain"),
      principal: val("agentos-mcpd-principal"),
      perms: val("agentos-mcpd-perms"),
      wanted: val("agentos-mcpd-wanted") || "use",
    }).then(done((n) => { mcpDomainOut = n; })).catch(fail);
  }
});


document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const done = (st: { note: string }) => { boardOut = st.note; return refresh(); };
  if (t.id === "agentos-board-create") {
    void invoke<{ id: string; note: string }>("agentos_board_create",
      { title: val("agentos-board-title") })
      .then((st) => { boardCurrent = st.id; return done(st); }).catch(fail);
  }
  if (t.id === "agentos-board-viewapply") {
    boardViewMode = val("agentos-board-viewmode") || "list"; void refresh();
  }
  const open = t.getAttribute("data-board-open");
  if (open) { boardCurrent = open; void refresh(); }
  const fav = t.getAttribute("data-board-fav");
  if (fav) void invoke<{ note: string }>("agentos_board_manage",
    { action: "favorite", boardId: fav, value: "" }).then(done).catch(fail);
  const arch = t.getAttribute("data-board-arch");
  if (arch) void invoke<{ note: string }>("agentos_board_manage",
    { action: "archive", boardId: arch, value: "" }).then(done).catch(fail);
  if (t.id === "agentos-board-itemadd") {
    void invoke<{ note: string }>("agentos_board_item_add", {
      boardId: boardCurrent, kind: val("agentos-board-kind"),
      title: val("agentos-board-itemtitle"), url: val("agentos-board-itemurl"),
      content: val("agentos-board-itemcontent"), grp: val("agentos-board-itemgrp"),
    }).then(done).catch(fail);
  }
  const itemAct = (attr: string, fn: (id: string) => Promise<{ note: string }>) => {
    const id = t.getAttribute(attr);
    if (id) void fn(id).then(done).catch(fail);
  };
  itemAct("data-board-convert", (id) => invoke("agentos_board_item_manage",
    { action: "convert_note", itemId: id, title: "", content: "", grp: "", targetBoard: "" }));
  itemAct("data-board-copy", (id) => invoke("agentos_board_item_manage",
    { action: "copy", itemId: id, title: "", content: "", grp: "", targetBoard: "" }));
  itemAct("data-board-refresh", (id) => invoke("agentos_board_source_refresh", { itemId: id }));
  itemAct("data-board-translate", (id) => invoke("agentos_board_translate", { itemId: id, lang: "中文" }));
  const vers = t.getAttribute("data-board-versions");
  if (vers) void invoke<{ items: Record<string, unknown>[]; note: string }>(
    "agentos_board_versions", { itemId: vers })
    .then((st) => { boardOut = st.note + "\n" + st.items.map((v) =>
      `${String(v.created_at_ms ?? "")} ${String(v.origin ?? "")} ${String(v.preview ?? "")}`).join("\n"); return refresh(); })
    .catch(fail);
  if (t.id === "agentos-board-invite") {
    void invoke<{ note: string }>("agentos_board_member_manage", {
      action: "invite", boardId: boardCurrent,
      email: val("agentos-board-email"), role: val("agentos-board-role"),
    }).then(done).catch(fail);
  }
  if (t.id === "agentos-board-skillshare") {
    void invoke<{ note: string }>("agentos_board_skill_manage", {
      action: "share", boardId: boardCurrent, skill: val("agentos-board-skill"),
    }).then(done).catch(fail);
  }
  const exp = t.getAttribute("data-board-export");
  if (exp) void invoke<{ body: string; filename: string; note: string }>(
    "agentos_board_export", { boardId: boardCurrent, format: exp })
    .then((st) => { boardOut = st.note + " · " + st.filename + "\n" + st.body; return refresh(); })
    .catch(fail);
  if (t.id === "agentos-board-context") {
    void invoke<{ context: string; note: string }>(
      "agentos_board_context", { boardId: boardCurrent })
      .then((st) => { boardOut = st.note + "\n" + st.context; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-board-share") {
    void invoke<{ link: string; note: string }>(
      "agentos_board_share", { boardId: boardCurrent })
      .then((st) => { boardOut = st.note + "\n" + st.link; return refresh(); })
      .catch(fail);
  }
  // ---- 阶段 2：项目/产物层 ----
  const ingest = (kind: string) => {
    const v = val("agentos-project-source");
    void invoke<{ note: string }>("agentos_project_source_ingest", {
      boardId: boardCurrent, kind, title: "",
      url: kind === "url" ? v : "", path: kind === "file" ? v : "", content: "",
    }).then(done).catch(fail);
  };
  if (t.id === "agentos-project-ingest-url") ingest("url");
  if (t.id === "agentos-project-ingest-file") ingest("file");
  if (t.id === "agentos-project-artifact") {
    if (!selected) { boardOut = "先在目标列表选中一个目标，再把产物进项目"; void refresh(); }
    else void invoke<{ note: string }>("agentos_project_artifact_save",
      { boardId: boardCurrent, goalId: selected }).then(done).catch(fail);
  }
  if (t.id === "agentos-project-memory") {
    void invoke<{ items: Record<string, unknown>[]; note: string }>(
      "agentos_project_memory_index", { boardId: boardCurrent })
      .then((st) => { boardOut = st.note + "\n" + st.items.map((i) =>
        `[${String(i.kind ?? "")}] ${String(i.title ?? "")}（${String(i.chars ?? 0)} 字）${i.url ? " " + String(i.url) : ""}\n  ${String(i.preview ?? "")}`).join("\n");
        return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-project-compile") {
    void invoke<{ note: string }>("agentos_project_compile",
      { boardId: boardCurrent }).then(done).catch(fail);
  }
  const diffId = t.getAttribute("data-project-diff");
  if (diffId) void invoke<{ items: Record<string, unknown>[] }>(
      "agentos_board_versions", { itemId: diffId })
    .then((st) => {
      const prev = st.items.find((v) => String(v.origin ?? "").startsWith("before_"))
        ?? st.items[1];
      return invoke<{ diff: string; note: string }>("agentos_project_diff",
        { itemId: diffId, versionA: prev ? String(prev.id ?? "") : "", versionB: "" });
    })
    .then((st) => { boardOut = st.note + "\n" + st.diff; return refresh(); })
    .catch(fail);
  const expMd = t.getAttribute("data-project-export-md");
  const expHtml = t.getAttribute("data-project-export-html");
  if (expMd || expHtml) void invoke<{ body: string; filename: string; note: string }>(
      "agentos_project_export_item",
      { itemId: expMd ?? expHtml, format: expMd ? "markdown" : "html" })
    .then((st) => { boardOut = st.note + " · " + st.filename + "\n" + st.body; return refresh(); })
    .catch(fail);
  const expandId = t.getAttribute("data-project-expand");
  if (expandId) void invoke<{ item: Record<string, unknown>; note: string }>(
      "agentos_project_memory_expand", { boardId: boardCurrent, itemId: expandId })
    .then((st) => { boardOut = st.note + "\n" + String(st.item.content ?? ""); return refresh(); })
    .catch(fail);
});
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const show = (st: { note: string }) => { deskOut = st.note; return refresh(); };
  if (t.id === "agentos-desk-theatre") {
    void invoke<{ id: string; prompt_for_a: string; note: string }>(
      "agentos_desk_theatre_start", { mode: val("agentos-desk-mode"),
        accountA: val("agentos-desk-a"), accountB: val("agentos-desk-b"),
        topic: val("agentos-desk-topic"), rounds: 3 })
      .then((st) => { deskTheatreId = st.id;
        deskOut = st.note + "\n" + st.prompt_for_a; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-desk-relay") {
    void invoke<{ prompt_for_next: string; note: string }>(
      "agentos_desk_theatre_relay", { theatreId: deskTheatreId,
        fromAccount: val("agentos-desk-from"), reply: val("agentos-desk-reply") })
      .then((st) => { deskOut = st.note + "\n" + st.prompt_for_next;
        return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-desk-handoff") {
    const parts = val("agentos-desk-handoff-ctx").split(/[,，]/);
    void invoke<{ pack: string; note: string }>("agentos_desk_handoff", {
      fromAccount: val("agentos-desk-a"), toAccount: val("agentos-desk-b"),
      context: parts[0] ?? "", progress: parts[1] ?? "", todo: parts[2] ?? "",
    }).then((st) => { deskOut = st.note + "\n" + st.pack; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-desk-shared-pub") {
    void invoke<{ note: string }>("agentos_desk_shared_manage", {
      action: "publish", kind: "skill", name: val("agentos-desk-shared-name"),
      payload: "", accounts: "",
    }).then(show).catch(fail);
  }
  if (t.id === "agentos-desk-shared-sync") {
    void invoke<{ note: string }>("agentos_desk_shared_manage", {
      action: "sync", kind: "skill", name: val("agentos-desk-shared-name"),
      payload: "", accounts: val("agentos-desk-a") + "," + val("agentos-desk-b"),
    }).then(show).catch(fail);
  }
  if (t.id === "agentos-desk-ws-create") {
    void invoke<{ note: string }>("agentos_desk_workspace_manage", {
      action: "create", name: val("agentos-desk-ws-name"),
      accounts: val("agentos-desk-a") + "," + val("agentos-desk-b"),
      memoryCard: val("agentos-desk-ws-card"),
    }).then(show).catch(fail);
  }
  if (t.id === "agentos-desk-ws-inject") {
    void invoke<{ injection: string; note: string }>(
      "agentos_desk_workspace_manage", { action: "inject",
        name: val("agentos-desk-ws-name"), accounts: "", memoryCard: "" })
      .then((st) => { deskOut = st.note + "\n" + st.injection;
        return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-desk-board") {
    void invoke<{ items: Record<string, unknown>[]; note: string }>(
      "agentos_desk_scheduled_manage", { action: "board", account: "",
        title: "", prompt: "", runAtMs: 0 })
      .then((st) => { deskOut = st.note + "\n" + st.items.map((i) =>
        `${String(i.account ?? "")} · ${String(i.title ?? "")} · ${String(i.status ?? "")}`).join("\n");
        return refresh(); }).catch(fail);
  }
  if (t.id === "agentos-desk-monitor") {
    void invoke<{ note: string }>("agentos_desk_monitor_manage", {
      action: "watch", account: val("agentos-desk-a"), watch: "reply",
    }).then(show).catch(fail);
  }
  if (t.id === "agentos-desk-palette") {
    void invoke<{ items: { name: string; command: string }[]; note: string }>(
      "agentos_desk_command_palette", { query: val("agentos-desk-palette-q") })
      .then((st) => { deskOut = st.note + "\n" + st.items.map((i) =>
        i.name + " → " + i.command).join("\n"); return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-desk-pin-set") {
    void invoke<{ note: string }>("agentos_desk_pin_manage",
      { action: "set", pin: val("agentos-desk-pin") }).then(show).catch(fail);
  }
  if (t.id === "agentos-desk-pin-verify") {
    void invoke<{ note: string }>("agentos_desk_pin_manage",
      { action: "verify", pin: val("agentos-desk-pin") }).then(show).catch(fail);
  }
  if (t.id === "agentos-desk-backup") {
    void invoke<{ body: string; note: string }>("agentos_desk_backup_manage",
      { action: "export", payload: "" })
      .then((st) => { deskOut = st.note + "\n" + st.body; return refresh(); })
      .catch(fail);
  }
  if (t.id === "agentos-desk-companion") {
    void invoke<{ note: string }>("agentos_desk_companion_manage",
      { action: "status", value: "" }).then(show).catch(fail);
  }
});
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const a = () => val("agentos-omp-a");
  const b = () => val("agentos-omp-b");
  const c = () => val("agentos-omp-c");
  const show = (p: Promise<unknown>) => {
    void p.then((r) => {
      ompOut = JSON.stringify(r, null, 2); return refresh();
    }).catch((e: unknown) => { ompOut = String(e); void refresh(); });
  };
  if (t.id === "agentos-omp-kernel") show(invoke("agentos_omp_kernel_manage", { action: "start", lang: a() || "python", kernelId: "", tool: "", args: "" }));
  if (t.id === "agentos-omp-lsp") show(invoke("agentos_omp_lsp_manage", { action: "write_check", file: a(), diagnostics: b(), errors: Number(c() || 0) }));
  if (t.id === "agentos-omp-dap") show(invoke("agentos_omp_dap_manage", { action: "launch", adapter: a() || "debugpy", target: b(), breakpoints: c(), sessionId: "" }));
  if (t.id === "agentos-omp-rule") show(invoke("agentos_omp_stream_rule_manage", { action: "add", pattern: a(), inject: b(), text: "" }));
  if (t.id === "agentos-omp-sub") show(invoke("agentos_omp_subagent_manage", { action: "spawn", role: a(), task: b(), schemaKeys: c(), subId: "", result: "" }));
  if (t.id === "agentos-omp-hub") show(invoke("agentos_omp_subagent_manage", { action: "hub", role: "", task: "", schemaKeys: "", subId: "", result: "" }));
  if (t.id === "agentos-omp-advisor") show(invoke("agentos_omp_advisor_manage", { action: "prompt", turn: b(), verdict: "", note: "" }));
  if (t.id === "agentos-omp-collab") show(invoke("agentos_omp_collab_manage", { action: "create", mode: a() || "view", token: "" }));
  if (t.id === "agentos-omp-web") show(invoke("agentos_omp_web_read", { query: a(), url: a(), content: b() }));
  if (t.id === "agentos-omp-review") show(invoke("agentos_omp_review_manage", { action: "record", target: a(), findings: b() }));
  if (t.id === "agentos-omp-hash") show(invoke("agentos_omp_hashline", { action: "annotate", content: b(), anchor: "", replacement: "" }));
  if (t.id === "agentos-omp-ghfs") show(invoke("agentos_omp_ghfs", { uri: a() }));
  if (t.id === "agentos-omp-retain") show(invoke("agentos_omp_memory_manage", { action: "retain", text: b(), tags: c() }));
  if (t.id === "agentos-omp-recall") show(invoke("agentos_omp_memory_manage", { action: "recall", text: b(), tags: "" }));
  if (t.id === "agentos-omp-acp") show(invoke("agentos_omp_acp_manage", { action: "compat_check", editor: a(), compat: b() }));
  if (t.id === "agentos-omp-commit") show(invoke("agentos_omp_commit_plan", { files: b() }));
});



// 阶段 3 handlers（模式模板 / 团队预设 / 技能中央库）
let libPlanNames: string[] = [];
document.addEventListener("click", (ev) => {
  const t = ev.target as HTMLElement;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLInputElement)?.value.trim() ?? "";
  const fail = (e: unknown) => { message = String(e); void refresh(); };
  const show = (p: Promise<unknown>, ok: string) => {
    void p.then((r) => {
      patternOut = typeof r === "string" ? r : JSON.stringify(r, null, 2);
      message = ok; return refresh();
    }).catch(fail);
  };
  if (t.dataset.agentosPatternGoal) {
    const title = val("agentos-pattern-title");
    if (!title) { message = "先填新目标标题"; void refresh(); return; }
    const detail = val("agentos-pattern-input");
    if (t.dataset.agentosPatternGoal === "commerce_video" && !detail) {
      message = "带货目标先填商品详情（名称/价格/规格/人群/卖点/合规红线），否则下游会编造参数";
      void refresh(); return;
    }
    show(invoke("agentos_pattern_create_goal", {
      key: t.dataset.agentosPatternGoal, title,
      input: detail || title,
      budgetLimit: Number(val("agentos-pattern-budget")) || 10,
    }), "已从模板建目标（任务图已展开）");
  }
  if (t.dataset.agentosPatternCopy) {
    const key = t.dataset.agentosPatternCopy;
    show(invoke("agentos_pattern_copy",
      { key, newKey: `${key}_copy_${Date.now() % 100000}` }), "模板已复制");
  }
  if (t.dataset.agentosPatternDel) {
    show(invoke("agentos_pattern_delete",
      { key: t.dataset.agentosPatternDel }), "模板已删除");
  }
  if (t.dataset.agentosPatternEdit) {
    const tpl = patternTpls.find((x) => x.key === t.dataset.agentosPatternEdit);
    const box = document.getElementById("agentos-pattern-json") as
      HTMLTextAreaElement | null;
    if (tpl && box) {
      box.value = JSON.stringify({ key: tpl.key, name: tpl.name,
        description: tpl.description, stages: tpl.stages }, null, 2);
      message = `模板 ${tpl.key} 已载入编辑框，改后点保存（留版本）`;
    }
  }
  if (t.id === "agentos-pattern-save") {
    try {
      const obj = JSON.parse(val("agentos-pattern-json")) as PatternTpl;
      show(invoke("agentos_pattern_save", {
        key: obj.key, name: obj.name, description: obj.description ?? "",
        stagesJson: JSON.stringify(obj.stages ?? []),
      }), "模板已保存");
    } catch (e) { fail(`模板 JSON 解析失败: ${String(e)}`); }
  }
  if (t.dataset.agentosTeamApply) {
    if (!boardCurrent) { message = "先在项目工作空间选中项目"; void refresh(); return; }
    show(invoke("agentos_team_preset_apply",
      { key: t.dataset.agentosTeamApply, boardId: boardCurrent }),
      "团队预设已套用到项目（仅路由建议，未绑账号）");
  }
  if (t.id === "agentos-lib-plan") {
    void invoke<{ plan: { name: string }[] }>("agentos_skill_load_plan",
      { query: val("agentos-lib-query"), maxSkills: 3 })
      .then((r) => {
        libPlanNames = r.plan.map((p) => p.name);
        patternOut = JSON.stringify(r, null, 2);
        message = libPlanNames.length
          ? `计划预览 ${libPlanNames.length} 个技能，未加载正文，确认后点确认加载`
          : "无匹配技能";
        return refresh();
      }).catch(fail);
  }
  if (t.id === "agentos-lib-confirm") {
    if (!libPlanNames.length) { message = "先做加载计划预览"; void refresh(); return; }
    show(invoke("agentos_skill_load_confirm",
      { namesJson: JSON.stringify(libPlanNames) }), "已确认加载计划内技能");
  }
  if (t.id === "agentos-lib-coll-save") {
    const names = val("agentos-lib-coll-skills").split(/[,，]/)
      .map((x) => x.trim()).filter(Boolean);
    show(invoke("agentos_skill_collection_save", {
      name: val("agentos-lib-coll-name"), description: "",
      skillNamesJson: JSON.stringify(names),
    }), "Collection 已保存");
  }
  if (t.id === "agentos-lib-assign-preview" ||
      t.id === "agentos-lib-assign-confirm") {
    show(invoke("agentos_skill_assign", {
      skillName: val("agentos-lib-assign-skill"),
      targetKind: (document.getElementById("agentos-lib-assign-kind") as
        HTMLSelectElement)?.value ?? "role",
      targetId: val("agentos-lib-assign-target"),
      confirmed: t.id === "agentos-lib-assign-confirm",
    }), t.id === "agentos-lib-assign-confirm"
      ? "技能已分发" : "分发预览（未落库）");
  }
});
