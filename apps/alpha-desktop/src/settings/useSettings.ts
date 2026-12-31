export type SettingsSection =
  | "general"
  | "appearance"
  | "editor"
  | "files"
  | "vcs"
  | "identity"
  | "security"
  | "sync"
  | "notifications"
  | "shortcuts"
  | "advanced";

export interface AlphaSettings {
  // General
  openLastProject: boolean;
  restoreTabs: boolean;
  confirmBeforeDelete: boolean;
  // Appearance
  theme: "dark" | "light" | "midnight" | "system";
  accent: "indigo" | "blue" | "emerald" | "violet";
  uiTextSize: number;
  uiFontWeight: 400 | 500;
  density: "comfortable" | "compact";
  reduceMotion: boolean;
  folderIconEnabled: boolean;
  // Editor
  editorFontFamily: "sf-mono" | "menlo" | "jetbrains";
  editorFontSize: number;
  editorLineHeight: 1.4 | 1.5 | 1.65;
  tabWidth: 2 | 4;
  indentWithSpaces: boolean;
  wordWrap: boolean;
  lineNumbers: boolean;
  autoSave: boolean;
  autoSaveDelayMs: number;
  trimTrailingSpaces: boolean;
  lineEndings: "lf" | "crlf";
  // Files
  showHiddenFiles: boolean;
  ignorePatterns: string;
  defaultApps: Record<string, string>;
  trashRetentionDays: 7 | 30 | 90;
  // Version control
  defaultBranch: string;
  commitReview: boolean;
  diffStyle: "unified" | "split";
  // Security
  autoLockMinutes: 0 | 5 | 15 | 30;
  lockOnWindowHide: boolean;
  useTouchId: boolean;
  clipboardClearSeconds: 15 | 30 | 60;
  // Sync & Backups
  autoSync: boolean;
  autoSyncIntervalSecs: 15 | 30 | 60;
  pauseOnMetered: boolean;
  // Notifications
  notifyCommits: boolean;
  notifyApprovals: boolean;
  notifySyncErrors: boolean;
  // Agents & Terminal
  terminalMode: "system" | "builtin";
  customAgents: Array<{ id: string; name: string; command: string; args?: string[] }>;
}

export const DEFAULT_SETTINGS: AlphaSettings = {
  openLastProject: true,
  restoreTabs: true,
  confirmBeforeDelete: true,
  theme: "dark",
  accent: "indigo",
  uiTextSize: 13.5,
  uiFontWeight: 400,
  density: "comfortable",
  reduceMotion: false,
  folderIconEnabled: true,
  editorFontFamily: "sf-mono",
  editorFontSize: 13.5,
  editorLineHeight: 1.5,
  tabWidth: 2,
  indentWithSpaces: true,
  wordWrap: false,
  lineNumbers: true,
  autoSave: true,
  autoSaveDelayMs: 1500,
  trimTrailingSpaces: false,
  lineEndings: "lf",
  showHiddenFiles: true,
  ignorePatterns: "",
  defaultApps: {},
  trashRetentionDays: 30,
  defaultBranch: "main",
  commitReview: true,
  diffStyle: "unified",
  autoLockMinutes: 0,
  lockOnWindowHide: false,
  useTouchId: true,
  clipboardClearSeconds: 30,
  autoSync: true,
  autoSyncIntervalSecs: 30,
  pauseOnMetered: true,
  notifyCommits: true,
  notifyApprovals: true,
  notifySyncErrors: true,
  terminalMode: "system",
  customAgents: [],
};

export const SECTION_SETTING_KEYS: Record<SettingsSection, Array<keyof AlphaSettings>> = {
  general: ["openLastProject", "restoreTabs", "confirmBeforeDelete"],
  appearance: ["theme", "accent", "uiTextSize", "uiFontWeight", "density", "reduceMotion", "folderIconEnabled"],
  editor: [
    "editorFontFamily",
    "editorFontSize",
    "editorLineHeight",
    "tabWidth",
    "indentWithSpaces",
    "wordWrap",
    "lineNumbers",
    "autoSave",
    "autoSaveDelayMs",
    "trimTrailingSpaces",
    "lineEndings",
  ],
  files: ["showHiddenFiles", "ignorePatterns", "defaultApps", "trashRetentionDays"],
  vcs: ["defaultBranch", "commitReview", "diffStyle"],
  identity: [],
  security: ["autoLockMinutes", "lockOnWindowHide", "useTouchId", "clipboardClearSeconds"],
  sync: ["autoSync", "autoSyncIntervalSecs", "pauseOnMetered"],
  notifications: ["notifyCommits", "notifyApprovals", "notifySyncErrors"],
  shortcuts: [],
  advanced: ["terminalMode", "customAgents"],
};

export function resetSettingsSection(
  current: AlphaSettings,
  section: SettingsSection
): AlphaSettings {
  const keys = SECTION_SETTING_KEYS[section];
  if (!keys || keys.length === 0) return current;
  const next = { ...current };
  for (const key of keys) {
    (next as Record<string, unknown>)[key] = DEFAULT_SETTINGS[key];
  }
  return next;
}

const SETTINGS_KEY = "alpha.settings.v1";

export function loadSettings(): AlphaSettings {
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<AlphaSettings>;
    return { ...DEFAULT_SETTINGS, ...parsed };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export function saveSettings(s: AlphaSettings): void {
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(s));
  } catch {
    // ignore storage errors
  }
}

const ACCENT_MAP: Record<AlphaSettings["accent"], { accent: string; hover: string; bg: string }> = {
  indigo: { accent: "#6366f1", hover: "#4f46e5", bg: "rgba(99, 102, 241, 0.14)" },
  blue: { accent: "#3b82f6", hover: "#2563eb", bg: "rgba(59, 130, 246, 0.14)" },
  emerald: { accent: "#10b981", hover: "#059669", bg: "rgba(16, 185, 129, 0.14)" },
  violet: { accent: "#8b5cf6", hover: "#7c3aed", bg: "rgba(139, 92, 246, 0.14)" },
};

export function resolveTheme(theme: AlphaSettings["theme"] | undefined): "dark" | "light" | "midnight" {
  if (theme === "light" || theme === "midnight" || theme === "dark") return theme;
  if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
    return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  return "dark";
}

export function applySettingsToDocument(s: AlphaSettings): void {
  const root = document.documentElement;
  const palette = ACCENT_MAP[s.accent] ?? ACCENT_MAP.indigo;
  const resolved = resolveTheme(s.theme);
  root.setAttribute?.("data-theme", resolved);
  root.style.colorScheme = resolved === "light" ? "light" : "dark";
  root.style.setProperty("--accent", palette.accent);
  root.style.setProperty("--accent-hover", palette.hover);
  root.style.setProperty("--accent-bg", palette.bg);
  root.style.setProperty("--font-weight-ui", String(s.uiFontWeight ?? 400));
  root.style.fontSize = `${s.uiTextSize}px`;
  root.classList.toggle("density-compact", s.density === "compact");
  root.classList.toggle("reduce-motion-force", s.reduceMotion);
}
