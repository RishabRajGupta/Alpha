export type CommandCategory =
  | "General"
  | "Navigation"
  | "Tabs"
  | "Explorer"
  | "Editor"
  | "Version Control"
  | "Vault";

export type CommandWhen = "always" | "unlocked" | "editor" | "explorer" | "noTextFocus";

export interface CommandDef {
  id: string;
  title: string;
  category: CommandCategory;
  defaultKey: string;
  altKey?: string;
  when: CommandWhen;
}

export interface RegisteredCommand extends CommandDef {
  enabled: boolean;
  run: () => void;
}

export const COMMAND_DEFS: CommandDef[] = [
  // General
  { id: "workbench.action.showCommands", title: "Command Palette", category: "General", defaultKey: "Mod+Shift+P", altKey: "Mod+K", when: "unlocked" },
  { id: "workbench.action.quickOpen", title: "Quick Open File", category: "General", defaultKey: "Mod+P", altKey: "t", when: "unlocked" },
  { id: "workbench.action.openSettings", title: "Open Settings", category: "General", defaultKey: "Mod+,", when: "always" },
  { id: "workbench.action.toggleSidebar", title: "Toggle Sidebar", category: "General", defaultKey: "Mod+B", when: "unlocked" },
  { id: "workbench.action.zoomIn", title: "Zoom In", category: "General", defaultKey: "Mod+=", when: "unlocked" },
  { id: "workbench.action.zoomOut", title: "Zoom Out", category: "General", defaultKey: "Mod+-", when: "unlocked" },
  { id: "workbench.action.zoomReset", title: "Reset Zoom", category: "General", defaultKey: "Mod+0", when: "unlocked" },

  // Navigation
  { id: "nav.code", title: "Go to Code", category: "Navigation", defaultKey: "Mod+1", when: "unlocked" },
  { id: "nav.backups", title: "Go to Backups", category: "Navigation", defaultKey: "Mod+2", when: "unlocked" },
  { id: "nav.share", title: "Go to Share", category: "Navigation", defaultKey: "Mod+3", when: "unlocked" },
  { id: "nav.team", title: "Go to Team", category: "Navigation", defaultKey: "Mod+4", when: "unlocked" },
  { id: "nav.codemap", title: "Go to Code Map", category: "Navigation", defaultKey: "Mod+5", when: "unlocked" },
  { id: "nav.extensions", title: "Go to Extensions", category: "Navigation", defaultKey: "Mod+6", when: "unlocked" },
  { id: "extensions.importGithub", title: "Import Extension from GitHub", category: "General", defaultKey: "", when: "unlocked" },
  { id: "workbench.view.explorer", title: "Show Explorer", category: "Navigation", defaultKey: "Mod+Shift+E", when: "unlocked" },
  { id: "workbench.view.changes", title: "Show Uncommitted Changes", category: "Navigation", defaultKey: "Ctrl+Shift+G", when: "unlocked" },
  { id: "workbench.action.findInFiles", title: "Search Across Files", category: "Navigation", defaultKey: "Mod+Shift+F", when: "unlocked" },
  { id: "workbench.action.toggleTerminal", title: "Toggle Terminal", category: "Navigation", defaultKey: "Ctrl+`", when: "unlocked" },
  { id: "agents.openPanel", title: "Agents: Open Panel", category: "General", defaultKey: "", when: "unlocked" },
  { id: "agents.reviewDiff", title: "Agents: Review Working Diff", category: "Version Control", defaultKey: "", when: "unlocked" },
  { id: "editor.toggleLivePreview", title: "View: Toggle Live Preview", category: "Editor", defaultKey: "Mod+Shift+V", when: "unlocked" },
  { id: "runner.run", title: "Runner: Run Active Preset", category: "Editor", defaultKey: "Mod+Shift+R", when: "unlocked" },
  { id: "runner.toggleOutput", title: "Runner: Toggle Output Panel", category: "Editor", defaultKey: "", when: "unlocked" },

  // Tabs
  { id: "workbench.action.closeActiveTab", title: "Close Active Tab", category: "Tabs", defaultKey: "Mod+W", when: "unlocked" },
  { id: "workbench.action.closeAllTabs", title: "Close All Tabs", category: "Tabs", defaultKey: "Mod+Alt+W", when: "unlocked" },
  { id: "workbench.action.reopenClosedTab", title: "Reopen Closed Tab", category: "Tabs", defaultKey: "Mod+Shift+T", when: "unlocked" },
  { id: "workbench.action.nextTab", title: "Next Tab", category: "Tabs", defaultKey: "Ctrl+Tab", when: "unlocked" },
  { id: "workbench.action.previousTab", title: "Previous Tab", category: "Tabs", defaultKey: "Ctrl+Shift+Tab", when: "unlocked" },

  // Explorer
  { id: "explorer.newFile", title: "New File", category: "Explorer", defaultKey: "Mod+N", when: "unlocked" },
  { id: "explorer.rename", title: "Rename Selected File", category: "Explorer", defaultKey: "Enter", when: "explorer" },
  { id: "explorer.delete", title: "Move Selected File to Trash", category: "Explorer", defaultKey: "Mod+Backspace", when: "explorer" },
  { id: "explorer.copy", title: "Copy Selected File", category: "Explorer", defaultKey: "Mod+C", when: "explorer" },
  { id: "explorer.cut", title: "Cut Selected File", category: "Explorer", defaultKey: "Mod+X", when: "explorer" },
  { id: "explorer.paste", title: "Paste File", category: "Explorer", defaultKey: "Mod+V", when: "explorer" },
  { id: "explorer.undo", title: "Undo Delete", category: "Explorer", defaultKey: "Mod+Z", when: "explorer" },

  // Editor
  { id: "editor.action.save", title: "Save File", category: "Editor", defaultKey: "Mod+S", when: "editor" },
  { id: "editor.action.saveAll", title: "Save All Files", category: "Editor", defaultKey: "Mod+Alt+S", when: "unlocked" },
  { id: "editor.action.find", title: "Find in File", category: "Editor", defaultKey: "Mod+F", when: "editor" },
  { id: "editor.action.replace", title: "Replace in File", category: "Editor", defaultKey: "Mod+Alt+F", when: "editor" },
  { id: "editor.action.gotoLine", title: "Go to Line", category: "Editor", defaultKey: "Ctrl+G", when: "editor" },
  { id: "editor.action.selectNextOccurrence", title: "Add Next Occurrence", category: "Editor", defaultKey: "Mod+D", when: "editor" },
  { id: "editor.action.selectAllOccurrences", title: "Select All Occurrences", category: "Editor", defaultKey: "Mod+Shift+L", when: "editor" },
  { id: "editor.action.toggleComment", title: "Toggle Line Comment", category: "Editor", defaultKey: "Mod+/", when: "editor" },
  { id: "editor.action.moveLinesUp", title: "Move Line Up", category: "Editor", defaultKey: "Alt+ArrowUp", when: "editor" },
  { id: "editor.action.moveLinesDown", title: "Move Line Down", category: "Editor", defaultKey: "Alt+ArrowDown", when: "editor" },
  { id: "editor.action.copyLinesUp", title: "Copy Line Up", category: "Editor", defaultKey: "Alt+Shift+ArrowUp", when: "editor" },
  { id: "editor.action.copyLinesDown", title: "Copy Line Down", category: "Editor", defaultKey: "Alt+Shift+ArrowDown", when: "editor" },
  { id: "editor.action.deleteLine", title: "Delete Line", category: "Editor", defaultKey: "Mod+Shift+K", when: "editor" },
  { id: "editor.action.indent", title: "Indent Line", category: "Editor", defaultKey: "Mod+]", when: "editor" },
  { id: "editor.action.outdent", title: "Outdent Line", category: "Editor", defaultKey: "Mod+[", when: "editor" },
  { id: "editor.action.fold", title: "Fold Block", category: "Editor", defaultKey: "Mod+Alt+[", when: "editor" },
  { id: "editor.action.unfold", title: "Unfold Block", category: "Editor", defaultKey: "Mod+Alt+]", when: "editor" },
  { id: "editor.action.toggleWordWrap", title: "Toggle Word Wrap", category: "Editor", defaultKey: "Alt+Z", when: "editor" },

  // Version Control
  { id: "vcs.commit", title: "Commit Changes", category: "Version Control", defaultKey: "Mod+Enter", when: "unlocked" },
  { id: "vcs.newBranch", title: "New Branch", category: "Version Control", defaultKey: "Mod+Shift+N", when: "unlocked" },
  { id: "vcs.switchBranch", title: "Switch Branch", category: "Version Control", defaultKey: "w", when: "noTextFocus" },
  { id: "vcs.push", title: "Push Changes", category: "Version Control", defaultKey: "Alt+Mod+P", when: "unlocked" },
  { id: "vcs.pull", title: "Pull Updates", category: "Version Control", defaultKey: "Shift+Mod+U", when: "unlocked" },
  { id: "vcs.refresh", title: "Refresh Workspace", category: "Version Control", defaultKey: "Mod+R", when: "unlocked" },

  // Vault
  { id: "vault.lock", title: "Lock Vault", category: "Vault", defaultKey: "Ctrl+Mod+L", when: "unlocked" },
  { id: "vault.audit", title: "Audit Vault Integrity", category: "Vault", defaultKey: "Shift+Mod+A", when: "unlocked" },
  { id: "vault.identity", title: "Device ID & Recovery Key", category: "Vault", defaultKey: "Mod+I", when: "always" },

  // Settings sections
  { id: "settings.general", title: "Open Settings: General", category: "General", defaultKey: "", when: "always" },
  { id: "settings.appearance", title: "Open Settings: Appearance", category: "General", defaultKey: "", when: "always" },
  { id: "settings.editor", title: "Open Settings: Editor", category: "General", defaultKey: "", when: "always" },
  { id: "settings.files", title: "Open Settings: Files", category: "General", defaultKey: "", when: "always" },
  { id: "settings.vcs", title: "Open Settings: Version Control", category: "General", defaultKey: "", when: "always" },
  { id: "settings.identity", title: "Open Settings: Identity", category: "General", defaultKey: "", when: "always" },
  { id: "settings.security", title: "Open Settings: Security", category: "General", defaultKey: "", when: "always" },
  { id: "settings.sync", title: "Open Settings: Sync & Backups", category: "General", defaultKey: "", when: "always" },
  { id: "settings.notifications", title: "Open Settings: Notifications", category: "General", defaultKey: "", when: "always" },
  { id: "settings.shortcuts", title: "Open Settings: Shortcuts", category: "General", defaultKey: "", when: "always" },
  { id: "settings.advanced", title: "Open Settings: Advanced", category: "General", defaultKey: "", when: "always" },
];

const KEYBINDINGS_STORAGE_KEY = "alpha.keybindings.v1";

export function loadKeybindingOverrides(): Record<string, string> {
  try {
    const raw = localStorage.getItem(KEYBINDINGS_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as Record<string, string>) : {};
  } catch {
    return {};
  }
}

export function saveKeybindingOverrides(overrides: Record<string, string>): void {
  try {
    localStorage.setItem(KEYBINDINGS_STORAGE_KEY, JSON.stringify(overrides));
  } catch {
    // ignore storage errors
  }
}

export function getEffectiveKey(def: CommandDef, overrides: Record<string, string>): string {
  if (Object.prototype.hasOwnProperty.call(overrides, def.id)) {
    return overrides[def.id];
  }
  return def.defaultKey;
}

export function normalizeCombo(combo: string): string {
  const trimmed = combo.trim();
  if (!trimmed) return "";
  const parts = trimmed.split("+").map((p) => p.trim()).filter(Boolean);
  let hasCtrl = false;
  let hasAlt = false;
  let hasShift = false;
  let hasMod = false;
  let key = "";
  for (const part of parts) {
    const lower = part.toLowerCase();
    if (lower === "ctrl" || lower === "control") hasCtrl = true;
    else if (lower === "alt" || lower === "option" || lower === "opt") hasAlt = true;
    else if (lower === "shift") hasShift = true;
    else if (lower === "mod" || lower === "cmd" || lower === "meta") hasMod = true;
    else if (lower === "enter" || lower === "return") key = "Enter";
    else if (lower === "backspace") key = "Backspace";
    else if (lower === "tab") key = "Tab";
    else if (lower === "space") key = "Space";
    else if (lower === "escape" || lower === "esc") key = "Escape";
    else if (lower === "arrowup") key = "ArrowUp";
    else if (lower === "arrowdown") key = "ArrowDown";
    else if (lower === "arrowleft") key = "ArrowLeft";
    else if (lower === "arrowright") key = "ArrowRight";
    else key = part.length === 1 ? part.toUpperCase() : part;
  }
  if (!key) return "";
  const out: string[] = [];
  if (hasCtrl) out.push("Ctrl");
  if (hasAlt) out.push("Alt");
  if (hasShift) out.push("Shift");
  if (hasMod) out.push("Mod");
  out.push(key);
  return out.join("+");
}

export function eventToCombo(e: KeyboardEvent): string {
  const k = e.key;
  if (["Meta", "Control", "Alt", "Shift"].includes(k)) return "";
  const parts: string[] = [];
  if (e.ctrlKey) parts.push("Ctrl");
  if (e.altKey) parts.push("Alt");
  if (e.shiftKey) parts.push("Shift");
  if (e.metaKey) parts.push("Mod");
  let keyNorm = k;
  if (k === " ") keyNorm = "Space";
  else if (k === "+") keyNorm = "=";
  else if (k.length === 1) keyNorm = k.toUpperCase();
  parts.push(keyNorm);
  return normalizeCombo(parts.join("+"));
}

const RESERVED_MAC_COMBOS = new Set([
  "Mod+Q",
  "Mod+H",
  "Mod+M",
  "Mod+Space",
  "Ctrl+Mod+F",
  "Mod+Tab",
]);

export function isMacReservedCombo(combo: string): boolean {
  return RESERVED_MAC_COMBOS.has(normalizeCombo(combo));
}

export function formatComboDisplay(combo: string): string {
  const norm = normalizeCombo(combo);
  if (!norm) return "";
  return norm
    .split("+")
    .map((p) => {
      if (p === "Ctrl") return "⌃";
      if (p === "Alt") return "⌥";
      if (p === "Shift") return "⇧";
      if (p === "Mod") return "⌘";
      if (p === "ArrowUp") return "↑";
      if (p === "ArrowDown") return "↓";
      if (p === "Enter") return "↩";
      if (p === "Backspace") return "⌫";
      if (p === "=") return "+";
      return p;
    })
    .join("");
}

export function findKeybindingConflicts(
  targetId: string,
  combo: string,
  overrides: Record<string, string>
): CommandDef[] {
  const norm = normalizeCombo(combo);
  if (!norm) return [];
  return COMMAND_DEFS.filter(
    (d) => d.id !== targetId && normalizeCombo(getEffectiveKey(d, overrides)) === norm
  );
}
