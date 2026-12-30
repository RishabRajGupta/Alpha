import { useMemo, useState } from "react";
import { alphaApi, normalizeError } from "../api/tauri";
import type { RepoStatus } from "../types/alpha";
import type { SidebarMode } from "./LeftRail";
import { DEFAULT_SETTINGS, type AlphaSettings } from "../settings/useSettings";

type SettingsSection =
  | "general"
  | "appearance"
  | "editor"
  | "files"
  | "vcs"
  | "security"
  | "sync"
  | "notifications"
  | "shortcuts"
  | "advanced";

const SECTIONS: Array<{ id: SettingsSection; label: string }> = [
  { id: "general", label: "General" },
  { id: "appearance", label: "Appearance" },
  { id: "editor", label: "Editor" },
  { id: "files", label: "Files" },
  { id: "vcs", label: "Version Control" },
  { id: "security", label: "Security" },
  { id: "sync", label: "Sync & Backups" },
  { id: "notifications", label: "Notifications" },
  { id: "shortcuts", label: "Shortcuts" },
  { id: "advanced", label: "Advanced" },
];

const SHORTCUTS = [
  { keys: "⌘1 – ⌘5", desc: "Switch between Code, Backups, Share, Team, and Code Map" },
  { keys: "⌘P", desc: "Quick Open file by name or path" },
  { keys: "⌘K", desc: "Open Command Palette" },
  { keys: "⌘,", desc: "Open Settings" },
  { keys: "⌘B", desc: "Cycle sidebar mode (Full / Icons / Hidden)" },
  { keys: "⌘L", desc: "Lock vault and zeroize session keys" },
  { keys: "⌘S", desc: "Save current file" },
  { keys: "⌘F", desc: "Find & replace inside editor" },
  { keys: "⌘G", desc: "Go to line in editor" },
  { keys: "⌘⏎", desc: "Review & commit changes" },
  { keys: "⌘⌫", desc: "Move selected file to Recycle Bin" },
];

interface Props {
  open: boolean;
  settings: AlphaSettings;
  sidebarMode: SidebarMode;
  status: RepoStatus | null;
  onChange: (next: AlphaSettings) => void;
  onChangeSidebarMode: (mode: SidebarMode) => void;
  onOpenIdentity: () => void;
  onOpenBackups: () => void;
  onVerify: () => void;
  onCopy: (text: string, label: string) => void;
  onClose: () => void;
}

export function SettingsModal({
  open,
  settings,
  sidebarMode,
  status,
  onChange,
  onChangeSidebarMode,
  onOpenIdentity,
  onOpenBackups,
  onVerify,
  onCopy,
  onClose,
}: Props) {
  const [section, setSection] = useState<SettingsSection>("general");
  const [shortcutQuery, setShortcutQuery] = useState("");
  const [diagText, setDiagText] = useState<string | null>(null);
  const [diagErr, setDiagErr] = useState<string | null>(null);

  const filteredShortcuts = useMemo(() => {
    const q = shortcutQuery.trim().toLowerCase();
    if (!q) return SHORTCUTS;
    return SHORTCUTS.filter(
      (s) => s.keys.toLowerCase().includes(q) || s.desc.toLowerCase().includes(q)
    );
  }, [shortcutQuery]);

  if (!open) return null;

  const set = <K extends keyof AlphaSettings>(key: K, val: AlphaSettings[K]) => {
    onChange({ ...settings, [key]: val });
  };

  const handleExportLogs = async () => {
    setDiagErr(null);
    try {
      const mac = await alphaApi.macAuthStatus().catch(() => null);
      const report = {
        appVersion: "1.0.0",
        exportedAt: new Date().toISOString(),
        repo: status
          ? {
              repoName: status.repoName,
              branch: status.activeBranch,
              headShort: status.headShort,
              durability: status.durability.label,
              objects: status.objectCount,
              chunks: status.chunkCount,
              role: status.myRole,
            }
          : null,
        macAuth: mac ? { label: mac.label, keychainUserPresenceEnforced: mac.keychainUserPresenceEnforced } : null,
        secretsIncluded: false,
      };
      const json = JSON.stringify(report, null, 2);
      setDiagText(json);
      onCopy(json, "Sanitized Diagnostics");
    } catch (err) {
      setDiagErr(normalizeError(err).message);
    }
  };

  return (
    <div
      className="modal-backdrop"
      style={{ paddingTop: 0, alignItems: "center", padding: 20 }}
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Settings"
        onClick={(e) => e.stopPropagation()}
        style={{
          width: "min(860px, 94vw)",
          height: "min(620px, 88vh)",
          background: "#121318",
          border: "1px solid var(--border-strong)",
          borderRadius: "var(--radius-lg)",
          display: "flex",
          overflow: "hidden",
          boxShadow: "0 28px 72px rgba(0, 0, 0, 0.78)",
        }}
      >
        <aside
          style={{
            width: 196,
            flexShrink: 0,
            borderRight: "1px solid var(--border-hairline)",
            background: "#0d0e13",
            padding: "14px 10px",
            display: "flex",
            flexDirection: "column",
            gap: 4,
            overflowY: "auto",
          }}
        >
          <div style={{ fontSize: 13, fontWeight: 600, padding: "4px 10px 8px", color: "var(--text-primary)" }}>
            Settings
          </div>
          {SECTIONS.map((s) => (
            <button
              key={s.id}
              type="button"
              className={`nav-item ${section === s.id ? "active" : ""}`}
              style={{ padding: "7px 10px", fontSize: 13 }}
              onClick={() => setSection(s.id)}
            >
              {s.label}
            </button>
          ))}
          <div style={{ marginTop: "auto", paddingTop: 10 }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              style={{ width: "100%" }}
              onClick={() => onChange(DEFAULT_SETTINGS)}
            >
              Reset All
            </button>
          </div>
        </aside>

        <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column" }}>
          <div className="pane-header" style={{ padding: "12px 18px" }}>
            <span className="card-title">{SECTIONS.find((s) => s.id === section)?.label}</span>
            <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>
              Done (Esc)
            </button>
          </div>

          <div style={{ flex: 1, overflowY: "auto", padding: 20, display: "flex", flexDirection: "column", gap: 14 }}>
            {section === "general" && (
              <>
                <label className="list-row">
                  <span>Open last project automatically on launch</span>
                  <input type="checkbox" checked={settings.openLastProject} onChange={(e) => set("openLastProject", e.target.checked)} />
                </label>
                <label className="list-row">
                  <span>Restore open editor tabs</span>
                  <input type="checkbox" checked={settings.restoreTabs} onChange={(e) => set("restoreTabs", e.target.checked)} />
                </label>
                <label className="list-row">
                  <span>Ask before moving files to Recycle Bin</span>
                  <input type="checkbox" checked={settings.confirmBeforeDelete} onChange={(e) => set("confirmBeforeDelete", e.target.checked)} />
                </label>
              </>
            )}

            {section === "appearance" && (
              <>
                <div className="list-row">
                  <span>Accent color</span>
                  <select className="branch-select" value={settings.accent} onChange={(e) => set("accent", e.target.value as AlphaSettings["accent"])}>
                    <option value="indigo">Indigo</option>
                    <option value="blue">Blue</option>
                    <option value="emerald">Emerald</option>
                    <option value="violet">Violet</option>
                  </select>
                </div>
                <div className="list-row">
                  <span>Interface text size ({settings.uiTextSize}px)</span>
                  <input type="range" min={13} max={16} step={0.5} value={settings.uiTextSize} onChange={(e) => set("uiTextSize", Number(e.target.value))} />
                </div>
                <div className="list-row">
                  <span>Density</span>
                  <select className="branch-select" value={settings.density} onChange={(e) => set("density", e.target.value as AlphaSettings["density"])}>
                    <option value="comfortable">Comfortable</option>
                    <option value="compact">Compact</option>
                  </select>
                </div>
                <div className="list-row">
                  <span>Sidebar mode</span>
                  <select className="branch-select" value={sidebarMode} onChange={(e) => onChangeSidebarMode(e.target.value as SidebarMode)}>
                    <option value="full">Full</option>
                    <option value="icons">Icons Only</option>
                    <option value="hidden">Hidden</option>
                  </select>
                </div>
                <label className="list-row">
                  <span>Reduce motion</span>
                  <input type="checkbox" checked={settings.reduceMotion} onChange={(e) => set("reduceMotion", e.target.checked)} />
                </label>
              </>
            )}

            {section === "editor" && (
              <>
                <div className="list-row">
                  <span>Editor font</span>
                  <select className="branch-select" value={settings.editorFontFamily} onChange={(e) => set("editorFontFamily", e.target.value as AlphaSettings["editorFontFamily"])}>
                    <option value="sf-mono">SF Mono</option>
                    <option value="menlo">Menlo</option>
                    <option value="jetbrains">JetBrains Mono</option>
                  </select>
                </div>
                <div className="list-row">
                  <span>Editor font size ({settings.editorFontSize}px)</span>
                  <input type="range" min={12} max={20} step={0.5} value={settings.editorFontSize} onChange={(e) => set("editorFontSize", Number(e.target.value))} />
                </div>
                <div className="list-row">
                  <span>Tab width</span>
                  <select className="branch-select" value={settings.tabWidth} onChange={(e) => set("tabWidth", Number(e.target.value) as 2 | 4)}>
                    <option value={2}>2 spaces</option>
                    <option value={4}>4 spaces</option>
                  </select>
                </div>
                <label className="list-row">
                  <span>Indent with spaces</span>
                  <input type="checkbox" checked={settings.indentWithSpaces} onChange={(e) => set("indentWithSpaces", e.target.checked)} />
                </label>
                <label className="list-row">
                  <span>Word wrap</span>
                  <input type="checkbox" checked={settings.wordWrap} onChange={(e) => set("wordWrap", e.target.checked)} />
                </label>
                <label className="list-row">
                  <span>Line numbers</span>
                  <input type="checkbox" checked={settings.lineNumbers} onChange={(e) => set("lineNumbers", e.target.checked)} />
                </label>
                <label className="list-row">
                  <span>Auto-save edited files</span>
                  <input type="checkbox" checked={settings.autoSave} onChange={(e) => set("autoSave", e.target.checked)} />
                </label>
                <div className="list-row">
                  <span>Auto-save delay ({settings.autoSaveDelayMs}ms)</span>
                  <input type="range" min={500} max={4000} step={250} value={settings.autoSaveDelayMs} onChange={(e) => set("autoSaveDelayMs", Number(e.target.value))} />
                </div>
                <label className="list-row">
                  <span>Trim trailing spaces on save</span>
                  <input type="checkbox" checked={settings.trimTrailingSpaces} onChange={(e) => set("trimTrailingSpaces", e.target.checked)} />
                </label>
                <div className="list-row">
                  <span>Line endings</span>
                  <select className="branch-select" value={settings.lineEndings} onChange={(e) => set("lineEndings", e.target.value as "lf" | "crlf")}>
                    <option value="lf">LF (macOS / Linux)</option>
                    <option value="crlf">CRLF (Windows)</option>
                  </select>
                </div>
              </>
            )}

            {section === "files" && (
              <>
                <label className="list-row">
                  <span>Show hidden dotfiles in tree</span>
                  <input type="checkbox" checked={settings.showHiddenFiles} onChange={(e) => set("showHiddenFiles", e.target.checked)} />
                </label>
                <div className="list-row">
                  <span>Recycle Bin retention</span>
                  <select className="branch-select" value={settings.trashRetentionDays} onChange={(e) => set("trashRetentionDays", Number(e.target.value) as 7 | 30 | 90)}>
                    <option value={7}>7 days</option>
                    <option value={30}>30 days</option>
                    <option value={90}>90 days</option>
                  </select>
                </div>
              </>
            )}

            {section === "vcs" && (
              <>
                <div className="list-row">
                  <span>Default branch name</span>
                  <input className="input mono" style={{ width: 160 }} value={settings.defaultBranch} onChange={(e) => set("defaultBranch", e.target.value)} />
                </div>
                <label className="list-row">
                  <span>Show Commit Review dialog before committing</span>
                  <input type="checkbox" checked={settings.commitReview} onChange={(e) => set("commitReview", e.target.checked)} />
                </label>
                <div className="list-row">
                  <span>Diff view style</span>
                  <select className="branch-select" value={settings.diffStyle} onChange={(e) => set("diffStyle", e.target.value as "unified" | "split")}>
                    <option value="unified">Unified</option>
                    <option value="split">Side-by-side</option>
                  </select>
                </div>
              </>
            )}

            {section === "security" && (
              <>
                <div className="banner-emerald" style={{ fontSize: 12.5 }}>
                  Encryption, branch permission checks, and cryptographic signature verification are always enforced by the Rust engine and cannot be disabled.
                </div>
                <div className="list-row">
                  <span>Auto-lock idle timeout</span>
                  <select className="branch-select" value={settings.autoLockMinutes} onChange={(e) => set("autoLockMinutes", Number(e.target.value) as 0 | 5 | 15 | 30)}>
                    <option value={0}>Off</option>
                    <option value={5}>5 minutes</option>
                    <option value={15}>15 minutes</option>
                    <option value={30}>30 minutes</option>
                  </select>
                </div>
                <label className="list-row">
                  <span>Lock vault when app loses focus / sleeps</span>
                  <input type="checkbox" checked={settings.lockOnWindowHide} onChange={(e) => set("lockOnWindowHide", e.target.checked)} />
                </label>
                <label className="list-row">
                  <span>Require Touch ID / Mac password for unlock &amp; reveal</span>
                  <input type="checkbox" checked={settings.useTouchId} onChange={(e) => set("useTouchId", e.target.checked)} />
                </label>
                <div className="list-row">
                  <span>Clear revealed recovery phrase &amp; clipboard after</span>
                  <select className="branch-select" value={settings.clipboardClearSeconds} onChange={(e) => set("clipboardClearSeconds", Number(e.target.value) as 15 | 30 | 60)}>
                    <option value={15}>15 seconds</option>
                    <option value={30}>30 seconds</option>
                    <option value={60}>60 seconds</option>
                  </select>
                </div>
                <div className="list-row">
                  <span>Device Identities &amp; Recovery</span>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => { onClose(); onOpenIdentity(); }}>
                    Manage Identities
                  </button>
                </div>
              </>
            )}

            {section === "sync" && (
              <>
                <label className="list-row">
                  <span>Auto-sync in background</span>
                  <input type="checkbox" checked={settings.autoSync} onChange={(e) => set("autoSync", e.target.checked)} />
                </label>
                <div className="list-row">
                  <span>Auto-sync interval</span>
                  <select className="branch-select" value={settings.autoSyncIntervalSecs} onChange={(e) => set("autoSyncIntervalSecs", Number(e.target.value) as 15 | 30 | 60)}>
                    <option value={15}>Every 15s</option>
                    <option value={30}>Every 30s</option>
                    <option value={60}>Every 60s</option>
                  </select>
                </div>
                <label className="list-row">
                  <span>Pause background sync when offline</span>
                  <input type="checkbox" checked={settings.pauseOnOffline} onChange={(e) => set("pauseOnOffline", e.target.checked)} />
                </label>
                <div className="list-row">
                  <span>Backup servers</span>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => { onClose(); onOpenBackups(); }}>
                    Open Backups
                  </button>
                </div>
              </>
            )}

            {section === "notifications" && (
              <>
                <label className="list-row">
                  <span>Notify on committed snapshots</span>
                  <input type="checkbox" checked={settings.notifyCommits} onChange={(e) => set("notifyCommits", e.target.checked)} />
                </label>
                <label className="list-row">
                  <span>Notify on approvals &amp; team updates</span>
                  <input type="checkbox" checked={settings.notifyApprovals} onChange={(e) => set("notifyApprovals", e.target.checked)} />
                </label>
                <label className="list-row">
                  <span>Notify on sync errors</span>
                  <input type="checkbox" checked={settings.notifySyncErrors} onChange={(e) => set("notifySyncErrors", e.target.checked)} />
                </label>
              </>
            )}

            {section === "shortcuts" && (
              <>
                <input
                  className="input"
                  placeholder="Search keyboard shortcuts…"
                  value={shortcutQuery}
                  onChange={(e) => setShortcutQuery(e.target.value)}
                />
                <div className="list-stack">
                  {filteredShortcuts.map((s) => (
                    <div key={s.keys} className="list-row">
                      <span style={{ fontSize: 13 }}>{s.desc}</span>
                      <span className="kbd" style={{ width: "auto" }}>{s.keys}</span>
                    </div>
                  ))}
                </div>
              </>
            )}

            {section === "advanced" && (
              <>
                <div className="list-row">
                  <span>App Version</span>
                  <span className="mono">Alpha Desktop v1.0.0</span>
                </div>
                {status && (
                  <div className="list-row">
                    <span>Repository Storage</span>
                    <span className="mono">{status.objectCount} objects · {status.chunkCount} chunks</span>
                  </div>
                )}
                <div className="list-row">
                  <span>Cryptographic Integrity Audit</span>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => { onClose(); onVerify(); }}>
                    Run Audit
                  </button>
                </div>
                <div className="list-row">
                  <span>Diagnostics (secrets removed)</span>
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => void handleExportLogs()}>
                    Export &amp; Copy Logs
                  </button>
                </div>
                {diagErr && <div className="banner-rose mono" style={{ fontSize: 12 }}>{diagErr}</div>}
                {diagText && (
                  <pre className="mono" style={{ padding: 12, borderRadius: 8, background: "var(--bg-elevated)", fontSize: 11.5, overflowX: "auto" }}>
                    {diagText}
                  </pre>
                )}
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
