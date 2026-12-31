export type TabId =
  | "workspace"
  | "replicas"
  | "inbox"
  | "governance"
  | "dependencies"
  | "extensions";

export interface ApiError {
  code: string;
  message: string;
}

export interface DurabilityInfo {
  state: "Healthy" | "SingleCopyAmber" | "AtRisk";
  exitCode: number;
  rMin: number;
  eligibleReplicas: number;
  singleCopyRiskAccepted: boolean;
  label: string;
}

export interface FileChange {
  path: string;
  status: "A" | "M" | "D";
}

export interface RepoStatus {
  unlocked: boolean;
  repoPath: string;
  repoName: string;
  projectIdHex: string;
  activeBranch: string;
  headHash: string | null;
  headShort: string;
  durability: DurabilityInfo;
  changes: FileChange[];
  objectCount: number;
  chunkCount: number;
  lastVerifiedOk: boolean | null;
  lastVerifiedMs: number | null;
  myRole: string;
  canCommitActiveBranch: boolean;
  commitBlockReason?: string | null;
}

export interface MemberItem {
  nodeId: string;
  displayName: string;
  role: string;
  teams: string[];
  branchScopes: string[];
}

export interface TeamItem {
  name: string;
  leadNodeId: string;
  memberNodeIds: string[];
  allowedBranchPatterns: string[];
}

export interface BranchRuleItem {
  pattern: string;
  requiredRoleToPush: string;
  minApprovals: number;
  requiredApproverRoles: string[];
  allowedTeams: string[];
}

export interface PolicyInfo {
  version: number;
  myNodeId: string;
  myRole: string;
  members: MemberItem[];
  teams: TeamItem[];
  branchRules: BranchRuleItem[];
}

export interface SnapshotItem {
  id: string;
  shortId: string;
  message: string;
  timestampMs: number;
  parents: string[];
  authorShort: string;
  pending?: boolean;
}

export interface BranchItem {
  name: string;
  refIdHex: string;
  headShort: string | null;
  active: boolean;
}

export interface VerifyReport {
  ok: boolean;
  snapshotsVerified: number;
  reflogEntries: number;
  timestampMs: number;
}

export interface IdentityStatus {
  hasIdentity: boolean;
  nodeId: string | null;
}

export interface IdentityCreated {
  nodeId: string;
  recoveryKeyHex: string;
}

export interface P2pTicketInfo {
  nodeId: string;
  ticket: string;
}

export interface StorageNodeItem {
  nodeId: string;
  nodeIdShort: string;
  failureDomain: string;
  status: string;
  url?: string | null;
}

export interface SyncResult {
  action: string;
  seq: number;
  appliedEntries: number;
  uploadedChunks: number;
  durability: DurabilityInfo;
  summary: string;
}

export interface DecryptedInbox {
  senderPubkeyHex: string;
  targetBranch: string;
  message: string;
  snapshotIdHex: string;
  payloadSize: number;
  timestampMs: number;
}

export interface GrantItem {
  id: string;
  guestPubkeyHex: string;
  expiresAt: number;
  maxDownloads: number;
  remainingDownloads: number;
  grantCborHex: string;
  shareUrl?: string | null;
}

export interface GrantVerify {
  valid: boolean;
  remainingDownloads: number;
  expiresAt: number;
}

export interface CrItem {
  id: string;
  title: string;
  branch: string;
  approvalsCount: number;
  requiredApprovals: number;
  checksPassed: number;
  readyToMerge: boolean;
  timestampMs: number;
}

export interface CrMergeCheck {
  crId: string;
  ready: boolean;
  reason: string;
}

export interface AuditRecordItem {
  seq: number;
  eventKind: string;
  actorShort: string;
  targetShort: string;
  prevHashShort: string;
  timestampMs: number;
}

export interface AuditReport {
  verified: boolean;
  recordCount: number;
  records: AuditRecordItem[];
}

export interface ToastMessage {
  id: string;
  kind: "success" | "warning" | "error";
  title: string;
  code?: string;
  detail?: string;
}

export interface IdentityShow {
  nodeId: string | null;
  exists: boolean;
  label?: string | null;
  backend?: string | null;
}

export interface IdentityRecordItem {
  id: string;
  label: string;
  nodeId: string;
  backend: string;
  createdAt: number;
  active: boolean;
}

export interface IdentityList {
  activeId: string | null;
  identities: IdentityRecordItem[];
}

export interface IdentityInit {
  nodeId: string;
  mnemonic: string;
}

export interface IdentityExport {
  mnemonic: string;
}

export interface ProjectIndexItem {
  projectIdHex: string;
  name: string;
  localPath: string;
  role: string;
  peerNodeIds: string[];
  branches: string[];
  updatedAt: number;
}

export interface SyncStatusEvent {
  state: "synced" | "pulling" | "pushing" | "committing" | "verifying" | "update_available" | "offline";
  phase: string;
  progressPct: number;
  lastSyncedAt: number | null;
  behindCount: number;
  updated: boolean;
  error?: string | null;
}

export interface TrashItem {
  id: string;
  originalPath: string;
  name: string;
  isDir: boolean;
  sizeBytes: number;
  deletedAtMs: number;
}

export interface MacAuthStatus {
  biometryAvailable: boolean;
  deviceAuthAvailable: boolean;
  keychainUserPresenceEnforced: boolean;
  label: string;
  note: string;
}

export interface IdentityReplaceRepoStatus {
  path: string;
  name: string;
  status: string;
  error?: string | null;
}

export interface IdentityReplaceReport {
  oldId: string;
  oldNodeId: string;
  newId: string;
  newNodeId: string;
  newMnemonic: string;
  repos: IdentityReplaceRepoStatus[];
  canRetireOld: boolean;
  warning: string;
}

export interface SearchMatch {
  path: string;
  line: number;
  column: number;
  matchLen?: number;
  preview: string;
}

export interface FuzzyFileMatch {
  path: string;
  score: number;
  indices: number[];
}

export interface BinaryFileData {
  path: string;
  mimeType: string;
  sizeBytes: number;
  bytes: number[];
  isExecutableOrScript: boolean;
}

export interface ExtensionThemeRef {
  id: string;
  label: string;
  path: string;
  uiTheme: string | null;
}

export interface ExtensionSnippetRef {
  language: string;
  path: string;
}

export interface ExtensionCommandContrib {
  id: string;
  title: string;
  action: string;
}

export interface ExtensionKeybindingContrib {
  command: string;
  key: string;
}

export interface NormalizedExtensionManifest {
  format: "nativealpha" | "vsix";
  id: string;
  version: string;
  displayName: string;
  description: string;
  license: string;
  runtime: string;
  permissions: string[];
  themes: ExtensionThemeRef[];
  snippets: ExtensionSnippetRef[];
  commands: ExtensionCommandContrib[];
  keybindings: ExtensionKeybindingContrib[];
  warnings: string[];
  skippedContributions: string[];
}

export interface InstalledExtension {
  id: string;
  version: string;
  displayName: string;
  description: string;
  license: string;
  enabled: boolean;
  pinned: boolean;
  source: string;
  commitSha: string | null;
  sha256Hex: string;
  checksumVerified: boolean;
  installedAtMs: number;
  installOrder: number;
  manifest: NormalizedExtensionManifest;
}

export interface ExtensionPreview {
  token: string;
  id: string;
  version: string;
  displayName: string;
  description: string;
  license: string;
  source: string;
  commitSha: string | null;
  sha256Hex: string;
  checksumStatus: string;
  permissions: string[];
  themesCount: number;
  snippetsCount: number;
  commandsCount: number;
  keybindingsCount: number;
  warnings: string[];
  skippedContributions: string[];
}

export interface RegistrySearchItem {
  id: string;
  version: string;
  displayName: string;
  publisher: string;
  description: string;
  source: string;
  compatibility: string;
}

export interface RegistrySearchResult {
  totalSize: number;
  offset: number;
  items: RegistrySearchItem[];
}

export interface RegistryDetail {
  id: string;
  version: string;
  displayName: string;
  publisher: string;
  description: string;
  license: string;
  source: string;
  downloadUrl: string;
  sha256: string | null;
  sha256Url: string | null;
  compatibility: string;
}

export interface ExtensionUpdateCheck {
  id: string;
  currentVersion: string;
  latestVersion: string;
  updateAvailable: boolean;
  source: string;
}

export interface ParsedTokenRule {
  tags: string[];
  color: string | null;
  fontStyle: string | null;
}

export interface ParsedExtensionTheme {
  id: string;
  label: string;
  appearance: string;
  colors: Record<string, string>;
  tokenRules: ParsedTokenRule[];
  unmappedScopes: string[];
}

export interface ParsedExtensionSnippet {
  name: string;
  prefix: string;
  template: string;
  description: string;
}

export interface ActiveExtensionTheme {
  extensionId: string;
  theme: ParsedExtensionTheme;
}

export interface ActiveExtensionCommand {
  extensionId: string;
  command: ExtensionCommandContrib;
}

export interface ActiveExtensionKeybinding {
  extensionId: string;
  binding: ExtensionKeybindingContrib;
}

export interface KeybindingConflict {
  key: string;
  winnerExtensionId: string;
  winnerCommand: string;
  loserExtensionId: string;
  loserCommand: string;
  reason: string;
}

export interface ActiveContributions {
  themes: ActiveExtensionTheme[];
  snippets: Record<string, ParsedExtensionSnippet[]>;
  commands: ActiveExtensionCommand[];
  keybindings: ActiveExtensionKeybinding[];
  conflicts: KeybindingConflict[];
}

export interface MacAppInfo {
  name: string;
  bundlePath: string;
  isDefault: boolean;
}

export interface SnapshotDiffFile {
  path: string;
  status: "added" | "modified" | "deleted";
  oldSize: number;
  newSize: number;
  diffPreview?: string | null;
}

export interface SnapshotInspect {
  oid: string;
  shortId: string;
  parentOid: string | null;
  authorNodeId: string;
  message: string;
  timestampMs: number;
  branch: string;
  fileCount: number;
  totalBytes: number;
  changedFiles: SnapshotDiffFile[];
}

export interface FileTreeNode {
  name: string;
  path: string;
  isDir: boolean;
  size: number;
  kind: "dir" | "code" | "image" | "doc" | "bin";
  children: FileTreeNode[];
}

export interface OpenFileResult {
  opened: boolean;
  fallback: string | null;
  message: string;
}

export interface DiffLine {
  kind: "ctx" | "add" | "del" | "skip";
  oldLine: number | null;
  newLine: number | null;
  text: string;
}

export interface WorkingDiffFile {
  path: string;
  status: "added" | "modified" | "deleted";
  additions: number;
  deletions: number;
  lines: DiffLine[];
}

export interface WorkingDiff {
  totalAdditions: number;
  totalDeletions: number;
  files: WorkingDiffFile[];
}

export interface DepNode {
  id: string;
  name: string;
  group: string;
  importsCount: number;
  dependentsCount: number;
  blastRadius: string[];
  inCycle: boolean;
}

export interface DepEdge {
  from: string;
  to: string;
  circular: boolean;
}

export interface DependencyGraph {
  nodes: DepNode[];
  edges: DepEdge[];
  cycleCount: number;
}

export interface TerminalSessionInfo {
  id: string;
  title: string;
  running: boolean;
}

export interface CustomAgentConfig {
  id: string;
  name: string;
  command: string;
  args?: string[];
}

export interface AgentStatusInfo {
  id: string;
  name: string;
  command: string;
  args: string[];
  installed: boolean;
  resolvedPath: string | null;
  installHint: string;
  builtin: boolean;
}

export interface RepoRemoveReport {
  removedFromIndex: boolean;
  removedFromPolicy: boolean;
  vaultDeleted: boolean;
  note?: string | null;
}

export type RunnerPresetId = "rust-test" | "rust-run" | "node" | "python";

export interface RunnerPreset {
  id: RunnerPresetId;
  label: string;
  program: string;
  requiresFile: boolean;
  description: string;
}

export interface RunnerStartResult {
  runId: string;
  presetId: RunnerPresetId;
}

export interface RunnerOutputEvent {
  runId: string;
  stream: "stdout" | "stderr" | "system";
  text: string;
  truncated: boolean;
}

export interface RunnerExitEvent {
  runId: string;
  status: "completed" | "failed" | "timed_out" | "cancelled";
  exitCode: number | null;
  elapsedMs: number;
  truncated: boolean;
}

export interface BackupTopologyNode {
  nodeId: string;
  label: string;
  roleGroup: "authority" | "replication" | "storage" | "degraded" | "unknown";
  failureDomain: string;
  health: "healthy" | "degraded" | "offline" | "unknown" | "stale";
  heartbeatState: "live" | "stale" | "unknown";
  lastSeenMs: number | null;
  usedBytes: number | null;
  capacityBytes: number | null;
  coveragePct: number | null;
  pinned: boolean;
  hasUrl: boolean;
}

export interface BackupTopologyStatus {
  generatedMs: number;
  durability: DurabilityInfo;
  localVaultBytes: number;
  snapshotCount: number;
  objectCount: number;
  chunkCount: number;
  nodes: BackupTopologyNode[];
}
