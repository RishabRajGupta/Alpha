import { useEffect, useMemo, useState } from "react";
import { alphaApi, normalizeError } from "../api/tauri";
import type {
  IdentityRecordItem,
  IdentityReplaceReport,
  IdentityShow,
  MacAuthStatus,
  RepoStatus,
} from "../types/alpha";
import type { SidebarMode } from "./LeftRail";
import { AlphaLogo } from "./AlphaLogo";
import { ShortcutEditor } from "./ShortcutEditor";
import {
  DEFAULT_SETTINGS,
  SECTION_SETTING_KEYS,
  resetSettingsSection,
  type AlphaSettings,
  type SettingsSection,
} from "../settings/useSettings";

const SECTIONS: Array<{ id: SettingsSection; label: string; keywords: string }> = [
  { id: "general", label: "General", keywords: "open last project restore tabs confirm delete" },
  { id: "appearance", label: "Appearance", keywords: "theme dark light midnight system accent color text size font weight density sidebar reduce motion" },
  { id: "editor", label: "Editor", keywords: "font size line height tab width spaces wrap line numbers autosave delay trim trailing line endings" },
  { id: "files", label: "Files", keywords: "hidden dotfiles ignore patterns default app trash retention recycle bin" },
  { id: "vcs", label: "Version Control", keywords: "default branch commit review diff unified split" },
  { id: "identity", label: "Identity", keywords: "device id node key recovery phrase mnemonic bip39 import replace retire touch id" },
  { id: "security", label: "Security", keywords: "auto lock timeout sleep focus touch id password clipboard clear" },
  { id: "sync", label: "Sync & Backups", keywords: "auto sync interval metered network pause backup servers" },
  { id: "notifications", label: "Notifications", keywords: "commits approvals sync errors toast" },
  { id: "shortcuts", label: "Shortcuts", keywords: "keybindings hotkeys keyboard" },
  { id: "advanced", label: "Advanced", keywords: "storage objects chunks audit verify integrity diagnostics logs version" },
];

interface Props {
  open: boolean;
  initialSection?: SettingsSection;
  settings: AlphaSettings;
  keybindings: Record<string, string>;
  sidebarMode: SidebarMode;
  status: RepoStatus | null;
  identity: IdentityShow;
  onChange: (next: AlphaSettings) => void;
  onChangeKeybindings: (next: Record<string, string>) => void;
  onChangeSidebarMode: (mode: SidebarMode) => void;
  onIdentityChanged: () => Promise<void>;
  onOpenBackups?: () => void;
  onVerify?: () => void;
  onCopy: (text: string, label: string) => void;
  onClose: () => void;
}

export function SettingsPage({
  open,
  initialSection,
  settings,
  keybindings,
  sidebarMode,
  status,
  identity,
  onChange,
  onChangeKeybindings,
  onChangeSidebarMode,
  onIdentityChanged,
  onOpenBackups,
  onVerify,
  onCopy,
  onClose,
}: Props) {
  const [section, setSection] = useState<SettingsSection>(initialSection ?? "general");
  const [searchQuery, setSearchQuery] = useState("");
  const [diagText, setDiagText] = useState<string | null>(null);
  const [diagErr, setDiagErr] = useState<string | null>(null);

  // Identity state
  const [idBusy, setIdBusy] = useState(false);
  const [idError, setIdError] = useState<string | null>(null);
  const [identities, setIdentities] = useState<IdentityRecordItem[]>([]);
  const [authStatus, setAuthStatus] = useState<MacAuthStatus | null>(null);
  const [newLabel, setNewLabel] = useState("");
  const [showNewForm, setShowNewForm] = useState(false);
  const [createdMnemonic, setCreatedMnemonic] = useState<string | null>(null);
  const [confirmReveal, setConfirmReveal] = useState(false);
  const [exportFormat, setExportFormat] = useState<"mnemonic" | "hex">("mnemonic");
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);
  const [revealSecondsLeft, setRevealSecondsLeft] = useState(0);
  const [replaceReport, setReplaceReport] = useState<IdentityReplaceReport | null>(null);
  const [retiredOld, setRetiredOld] = useState(false);
  const [importInput, setImportInput] = useState("");
  const [importLabel, setImportLabel] = useState("");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [newExt, setNewExt] = useState("");
  const [newAppName, setNewAppName] = useState("");

  useEffect(() => {
    if (open && initialSection) {
      setSection(initialSection);
    }
  }, [open, initialSection]);

  const loadIdentityData = async () => {
    try {
      const [res, mac] = await Promise.all([
        alphaApi.identityList(),
        alphaApi.macAuthStatus().catch(() => null),
      ]);
      setIdentities(res.identities);
      if (mac) setAuthStatus(mac);
    } catch {
      // ignore outside Tauri
    }
  };

  useEffect(() => {
    if (!open) return;
    void loadIdentityData();
  }, [open]);

  // Auto-hide revealed secret after settings.clipboardClearSeconds and clear clipboard if matching.
  useEffect(() => {
    if (!revealedSecret) {
      setRevealSecondsLeft(0);
      return;
    }
    const total = settings.clipboardClearSeconds || 30;
    setRevealSecondsLeft(total);
    const interval = window.setInterval(() => {
      setRevealSecondsLeft((prev) => {
        if (prev <= 1) {
          window.clearInterval(interval);
          const secretToClear = revealedSecret;
          setRevealedSecret(null);
          void alphaApi.clipboardClearIfMatches(secretToClear).catch(() => {});
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(interval);
  }, [revealedSecret, settings.clipboardClearSeconds]);

  const filteredSections = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return SECTIONS;
    return SECTIONS.filter(
      (s) => s.label.toLowerCase().includes(q) || s.keywords.toLowerCase().includes(q)
    );
  }, [searchQuery]);

  useEffect(() => {
    if (filteredSections.length > 0 && !filteredSections.some((s) => s.id === section)) {
      setSection(filteredSections[0].id);
    }
  }, [filteredSections, section]);

  if (!open) return null;

  const set = <K extends keyof AlphaSettings>(key: K, val: AlphaSettings[K]) => {
    onChange({ ...settings, [key]: val });
  };

  const canResetSection =
    (SECTION_SETTING_KEYS[section] && SECTION_SETTING_KEYS[section].length > 0) ||
    section === "appearance" ||
    section === "shortcuts";

  const handleResetSection = () => {
    if (section === "shortcuts") {
      onChangeKeybindings({});
      return;
    }
    if (section === "appearance") {
      onChangeSidebarMode("full");
    }
    onChange(resetSettingsSection(settings, section));
  };

  const copyWithFeedback = (text: string, label: string, tag: string) => {
    onCopy(text, label);
    setCopiedKey(tag);
    setTimeout(() => setCopiedKey((prev) => (prev === tag ? null : prev)), 1500);
  };

  const handleInitIdentity = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setIdBusy(true);
    setIdError(null);
    try {
      const res = await alphaApi.identityInit(newLabel.trim() || undefined);
      setCreatedMnemonic(res.mnemonic);
      setNewLabel("");
      setShowNewForm(false);
      await loadIdentityData();
      await onIdentityChanged();
    } catch (err) {
      setIdError(normalizeError(err).message);
    } finally {
      setIdBusy(false);
    }
  };

  const handleSwitchIdentity = async (id: string) => {
    setIdBusy(true);
    setIdError(null);
    setRevealedSecret(null);
    setCreatedMnemonic(null);
    try {
      await alphaApi.identitySwitch(id);
      await loadIdentityData();
      await onIdentityChanged();
    } catch (err) {
      setIdError(normalizeError(err).message);
    } finally {
      setIdBusy(false);
    }
  };

  const handleRevealSecret = async (fmt: "mnemonic" | "hex" = exportFormat) => {
    if (!confirmReveal) return;
    setIdBusy(true);
    setIdError(null);
    try {
      const res = await alphaApi.identityExport(true, fmt, settings.useTouchId);
      setRevealedSecret(res.mnemonic);
    } catch (err) {
      setIdError(normalizeError(err).message);
    } finally {
      setIdBusy(false);
    }
  };

  const handleReplaceIdentity = async () => {
    setIdBusy(true);
    setIdError(null);
    setRetiredOld(false);
    try {
      const report = await alphaApi.identityReplace();
      setReplaceReport(report);
      await loadIdentityData();
      await onIdentityChanged();
    } catch (err) {
      setIdError(normalizeError(err).message);
    } finally {
      setIdBusy(false);
    }
  };

  const handleRetireIdentity = async (id: string) => {
    setIdBusy(true);
    setIdError(null);
    try {
      await alphaApi.identityRetire(id);
      if (replaceReport && replaceReport.oldId === id) {
        setRetiredOld(true);
      }
      await loadIdentityData();
    } catch (err) {
      setIdError(normalizeError(err).message);
    } finally {
      setIdBusy(false);
    }
  };

  const handleImportIdentity = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = importInput.trim().replace(/\s+/g, " ");
    if (!cleaned) return;
    setIdBusy(true);
    setIdError(null);
    try {
      await alphaApi.identityImport(cleaned, importLabel.trim() || undefined);
      setImportInput("");
      setImportLabel("");
      setCreatedMnemonic(null);
      setRevealedSecret(null);
      await loadIdentityData();
      await onIdentityChanged();
    } catch (err) {
      setIdError(normalizeError(err).message);
    } finally {
      setIdBusy(false);
    }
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
        macAuth: mac
          ? { label: mac.label, keychainUserPresenceEnforced: mac.keychainUserPresenceEnforced }
          : null,
        secretsIncluded: false,
      };
      const json = JSON.stringify(report, null, 2);
      setDiagText(json);
      onCopy(json, "Sanitized Diagnostics");
    } catch (err) {
      setDiagErr(normalizeError(err).message);
    }
  };

  const handleAddDefaultApp = (e: React.FormEvent) => {
    e.preventDefault();
    const ext = newExt.trim().replace(/^\./, "").toLowerCase();
    const app = newAppName.trim();
    if (!ext || !app) return;
    set("defaultApps", { ...settings.defaultApps, [ext]: app });
    setNewExt("");
    setNewAppName("");
  };

  return (
    <div
      role="region"
      aria-label="Settings"
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 230,
        background: "var(--bg-canvas)",
        display: "flex",
        flexDirection: "column",
        overflow: "hidden",
      }}
    >
      {/* Top Bar */}
      <header
        data-tauri-drag-region
        style={{
          height: 52,
          flexShrink: 0,
          borderBottom: "1px solid var(--border-hairline)",
          background: "var(--bg-chrome-solid)",
          padding: "0 20px",
          display: "flex",
          alignItems: "center",
          gap: 14,
        }}
      >
        <button type="button" className="btn btn-secondary btn-sm shrink-0" onClick={onClose}>
          ← Back (Esc)
        </button>
        <span style={{ fontSize: 14, fontWeight: 600, color: "var(--text-primary)" }}>
          Settings
        </span>
        <div style={{ flex: 1, maxWidth: 420, marginLeft: 12 }}>
          <input
            type="search"
            className="input"
            placeholder="Search settings (e.g. Touch ID, font, wrap, owner)..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            style={{ width: "100%" }}
          />
        </div>
        <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 8 }}>
          {status && (
            <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
              {status.repoName} · {status.activeBranch}
            </span>
          )}
        </div>
      </header>

      {/* Main Split Body */}
      <div style={{ flex: 1, minHeight: 0, display: "flex" }}>
        {/* Left Category List */}
        <aside
          style={{
            width: 220,
            flexShrink: 0,
            borderRight: "1px solid var(--border-hairline)",
            background: "var(--bg-chrome-solid)",
            padding: "14px 10px",
            display: "flex",
            flexDirection: "column",
            gap: 3,
            overflowY: "auto",
          }}
        >
          {filteredSections.map((s) => {
            const isActive = section === s.id;
            return (
              <button
                key={s.id}
                type="button"
                aria-current={isActive ? "page" : undefined}
                className={`nav-item ${isActive ? "active" : ""}`}
                style={{
                  padding: "8px 12px",
                  fontSize: 13,
                  outline: "none",
                  background: isActive ? "var(--accent-bg)" : "transparent",
                  color: isActive ? "var(--text-primary)" : "var(--text-secondary)",
                }}
                onClick={() => setSection(s.id)}
              >
                {s.label}
              </button>
            );
          })}
          {filteredSections.length === 0 && (
            <span style={{ fontSize: 12, color: "var(--text-muted)", padding: "8px 12px" }}>
              No matching sections
            </span>
          )}
          <div style={{ marginTop: "auto", paddingTop: 12 }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              style={{ width: "100%" }}
              onClick={() => {
                onChange(DEFAULT_SETTINGS);
                onChangeKeybindings({});
                onChangeSidebarMode("full");
              }}
            >
              Reset All Settings
            </button>
          </div>
        </aside>

        {/* Right Content Area */}
        <main
          style={{
            flex: 1,
            minWidth: 0,
            overflowY: "auto",
            padding: "24px 32px",
          }}
        >
          <div
            style={{
              maxWidth: 760,
              margin: "0 auto",
              display: "flex",
              flexDirection: "column",
              gap: 16,
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 12,
                paddingBottom: 10,
                borderBottom: "1px solid var(--border-hairline)",
              }}
            >
              <h1 style={{ margin: 0, fontSize: 18, fontWeight: 600 }}>
                {SECTIONS.find((s) => s.id === section)?.label}
              </h1>
              {canResetSection && (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={handleResetSection}
                >
                  Reset Section
                </button>
              )}
            </div>

            {section === "general" && (
              <>
                <label className="list-row">
                  <span>Open last project automatically on launch</span>
                  <input
                    type="checkbox"
                    checked={settings.openLastProject}
                    onChange={(e) => set("openLastProject", e.target.checked)}
                  />
                </label>
                <label className="list-row">
                  <span>Restore open editor tabs</span>
                  <input
                    type="checkbox"
                    checked={settings.restoreTabs}
                    onChange={(e) => set("restoreTabs", e.target.checked)}
                  />
                </label>
                <label className="list-row">
                  <span>Confirm before moving files to Trash</span>
                  <input
                    type="checkbox"
                    checked={settings.confirmBeforeDelete}
                    onChange={(e) => set("confirmBeforeDelete", e.target.checked)}
                  />
                </label>
              </>
            )}

            {section === "appearance" && (
              <>
                <div className="card" style={{ padding: 14, display: "flex", flexDirection: "column", gap: 10 }}>
                  <span style={{ fontSize: 13, fontWeight: 600 }}>Theme</span>
                  <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: 10 }}>
                    {(
                      [
                        { id: "dark", label: "Dark", desc: "VS Code Dark+", logo: "dark" },
                        { id: "light", label: "Light", desc: "macOS Light", logo: "light" },
                        { id: "midnight", label: "Midnight", desc: "Deep Obsidian", logo: "dark" },
                        { id: "system", label: "System", desc: "Match macOS", logo: "dark" },
                      ] as const
                    ).map((t) => {
                      const active = settings.theme === t.id;
                      return (
                        <button
                          key={t.id}
                          type="button"
                          onClick={() => set("theme", t.id)}
                          style={{
                            padding: "10px 8px",
                            borderRadius: "var(--radius-md)",
                            border: active ? "1.5px solid var(--accent)" : "1px solid var(--border-hairline)",
                            background: active ? "var(--accent-bg)" : "var(--bg-elevated)",
                            cursor: "pointer",
                            display: "flex",
                            flexDirection: "column",
                            alignItems: "center",
                            gap: 6,
                            color: "var(--text-primary)",
                          }}
                        >
                          <AlphaLogo size={34} variant={t.logo} />
                          <span style={{ fontSize: 12.5, fontWeight: 600 }}>{t.label}</span>
                          <span style={{ fontSize: 11, color: "var(--text-muted)" }}>{t.desc}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
                <div className="list-row">
                  <span>Accent color</span>
                  <select
                    className="branch-select"
                    value={settings.accent}
                    onChange={(e) => set("accent", e.target.value as AlphaSettings["accent"])}
                  >
                    <option value="indigo">Indigo</option>
                    <option value="blue">Blue</option>
                    <option value="emerald">Emerald</option>
                    <option value="violet">Violet</option>
                  </select>
                </div>
                <div className="list-row" style={{ gap: 14 }}>
                  <span style={{ whiteSpace: "nowrap" }}>Interface text size</span>
                  <div style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
                    <input
                      type="range"
                      min={13}
                      max={16}
                      step={0.5}
                      value={settings.uiTextSize}
                      onChange={(e) => set("uiTextSize", Number(e.target.value))}
                    />
                    <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", minWidth: 34, textAlign: "right" }}>
                      {settings.uiTextSize}px
                    </span>
                  </div>
                </div>
                <div className="list-row">
                  <span>Interface font weight</span>
                  <select
                    className="branch-select"
                    value={settings.uiFontWeight}
                    onChange={(e) => set("uiFontWeight", Number(e.target.value) as 400 | 500)}
                  >
                    <option value={400}>Regular (400)</option>
                    <option value={500}>Medium (500)</option>
                  </select>
                </div>
                <div className="list-row">
                  <span>Density</span>
                  <select
                    className="branch-select"
                    value={settings.density}
                    onChange={(e) => set("density", e.target.value as AlphaSettings["density"])}
                  >
                    <option value="comfortable">Comfortable</option>
                    <option value="compact">Compact</option>
                  </select>
                </div>
                <div className="list-row">
                  <span>Sidebar mode</span>
                  <select
                    className="branch-select"
                    value={sidebarMode}
                    onChange={(e) => onChangeSidebarMode(e.target.value as SidebarMode)}
                  >
                    <option value="full">Full</option>
                    <option value="icons">Icons Only</option>
                    <option value="hidden">Hidden</option>
                  </select>
                </div>
                <label className="list-row">
                  <span>Reduce motion</span>
                  <input
                    type="checkbox"
                    checked={settings.reduceMotion}
                    onChange={(e) => set("reduceMotion", e.target.checked)}
                  />
                </label>
              </>
            )}

            {section === "editor" && (
              <>
                <div className="list-row">
                  <span>Editor font</span>
                  <select
                    className="branch-select"
                    value={settings.editorFontFamily}
                    onChange={(e) =>
                      set("editorFontFamily", e.target.value as AlphaSettings["editorFontFamily"])
                    }
                  >
                    <option value="sf-mono">SF Mono</option>
                    <option value="menlo">Menlo</option>
                    <option value="jetbrains">JetBrains Mono</option>
                  </select>
                </div>
                <div className="list-row">
                  <span>Editor font size ({settings.editorFontSize}px)</span>
                  <input
                    type="range"
                    min={12}
                    max={20}
                    step={0.5}
                    value={settings.editorFontSize}
                    onChange={(e) => set("editorFontSize", Number(e.target.value))}
                  />
                </div>
                <div className="list-row">
                  <span>Editor line height</span>
                  <select
                    className="branch-select"
                    value={settings.editorLineHeight}
                    onChange={(e) =>
                      set("editorLineHeight", Number(e.target.value) as 1.4 | 1.5 | 1.65)
                    }
                  >
                    <option value={1.4}>Compact (1.4)</option>
                    <option value={1.5}>Standard (1.5)</option>
                    <option value={1.65}>Relaxed (1.65)</option>
                  </select>
                </div>
                <div className="list-row">
                  <span>Tab width</span>
                  <select
                    className="branch-select"
                    value={settings.tabWidth}
                    onChange={(e) => set("tabWidth", Number(e.target.value) as 2 | 4)}
                  >
                    <option value={2}>2 spaces</option>
                    <option value={4}>4 spaces</option>
                  </select>
                </div>
                <label className="list-row">
                  <span>Indent with spaces</span>
                  <input
                    type="checkbox"
                    checked={settings.indentWithSpaces}
                    onChange={(e) => set("indentWithSpaces", e.target.checked)}
                  />
                </label>
                <label className="list-row">
                  <span>Word wrap</span>
                  <input
                    type="checkbox"
                    checked={settings.wordWrap}
                    onChange={(e) => set("wordWrap", e.target.checked)}
                  />
                </label>
                <label className="list-row">
                  <span>Line numbers</span>
                  <input
                    type="checkbox"
                    checked={settings.lineNumbers}
                    onChange={(e) => set("lineNumbers", e.target.checked)}
                  />
                </label>
                <label className="list-row">
                  <span>Auto-save edited files</span>
                  <input
                    type="checkbox"
                    checked={settings.autoSave}
                    onChange={(e) => set("autoSave", e.target.checked)}
                  />
                </label>
                <div className="list-row">
                  <span>Auto-save delay ({settings.autoSaveDelayMs}ms)</span>
                  <input
                    type="range"
                    min={500}
                    max={4000}
                    step={250}
                    value={settings.autoSaveDelayMs}
                    onChange={(e) => set("autoSaveDelayMs", Number(e.target.value))}
                  />
                </div>
                <label className="list-row">
                  <span>Trim trailing spaces on save</span>
                  <input
                    type="checkbox"
                    checked={settings.trimTrailingSpaces}
                    onChange={(e) => set("trimTrailingSpaces", e.target.checked)}
                  />
                </label>
                <div className="list-row">
                  <span>Line endings</span>
                  <select
                    className="branch-select"
                    value={settings.lineEndings}
                    onChange={(e) => set("lineEndings", e.target.value as "lf" | "crlf")}
                  >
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
                  <input
                    type="checkbox"
                    checked={settings.showHiddenFiles}
                    onChange={(e) => set("showHiddenFiles", e.target.checked)}
                  />
                </label>
                <div className="list-row" style={{ flexWrap: "wrap", gap: 10 }}>
                  <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                    <span>Explorer ignore patterns</span>
                    <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      Comma-separated substrings or *.ext patterns hidden from the file tree
                    </span>
                  </div>
                  <input
                    className="input mono"
                    style={{ width: 260 }}
                    placeholder="*.log, node_modules, target"
                    value={settings.ignorePatterns}
                    onChange={(e) => set("ignorePatterns", e.target.value)}
                  />
                </div>
                <div className="list-row">
                  <span>Trash retention</span>
                  <select
                    className="branch-select"
                    value={settings.trashRetentionDays}
                    onChange={(e) =>
                      set("trashRetentionDays", Number(e.target.value) as 7 | 30 | 90)
                    }
                  >
                    <option value={7}>7 days</option>
                    <option value={30}>30 days</option>
                    <option value={90}>90 days</option>
                  </select>
                </div>
                <div className="card" style={{ padding: 14, display: "flex", flexDirection: "column", gap: 10 }}>
                  <span style={{ fontSize: 13, fontWeight: 600 }}>Default app per file type</span>
                  <form onSubmit={handleAddDefaultApp} style={{ display: "flex", gap: 8 }}>
                    <input
                      className="input mono"
                      style={{ width: 110 }}
                      placeholder="ext (e.g. pdf)"
                      value={newExt}
                      onChange={(e) => setNewExt(e.target.value)}
                    />
                    <input
                      className="input"
                      style={{ flex: 1 }}
                      placeholder="Mac app name (e.g. Preview)"
                      value={newAppName}
                      onChange={(e) => setNewAppName(e.target.value)}
                    />
                    <button type="submit" className="btn btn-secondary btn-sm">
                      Add
                    </button>
                  </form>
                  {Object.entries(settings.defaultApps).length > 0 && (
                    <div className="list-stack">
                      {Object.entries(settings.defaultApps).map(([ext, app]) => (
                        <div key={ext} className="list-row">
                          <span className="mono">.{ext} → {app}</span>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => {
                              const next = { ...settings.defaultApps };
                              delete next[ext];
                              set("defaultApps", next);
                            }}
                          >
                            Remove
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </>
            )}

            {section === "vcs" && (
              <>
                <div className="list-row">
                  <span>Default branch name</span>
                  <input
                    className="input mono"
                    style={{ width: 180 }}
                    value={settings.defaultBranch}
                    onChange={(e) => set("defaultBranch", e.target.value)}
                  />
                </div>
                <label className="list-row">
                  <span>Show Commit Review dialog before committing</span>
                  <input
                    type="checkbox"
                    checked={settings.commitReview}
                    onChange={(e) => set("commitReview", e.target.checked)}
                  />
                </label>
                <div className="list-row">
                  <span>Diff view style</span>
                  <select
                    className="branch-select"
                    value={settings.diffStyle}
                    onChange={(e) => set("diffStyle", e.target.value as "unified" | "split")}
                  >
                    <option value="unified">Unified</option>
                    <option value="split">Side-by-side</option>
                  </select>
                </div>
              </>
            )}

            {section === "identity" && (
              <>
                {authStatus && (
                  <div
                    className="card"
                    style={{ padding: "12px 14px", display: "flex", flexDirection: "column", gap: 4 }}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                      <span style={{ fontSize: 13, fontWeight: 600 }}>Unlock &amp; Reveal Protection</span>
                      <span className="pill pill-amber" style={{ fontSize: 11 }}>
                        {authStatus.label}
                      </span>
                    </div>
                    <span style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.45 }}>
                      {authStatus.note}
                    </span>
                  </div>
                )}

                {idError && (
                  <div className="banner-rose mono" style={{ fontSize: 12, padding: 10, borderRadius: 8, wordBreak: "break-word" }}>
                    {idError}
                  </div>
                )}

                {/* Active Device ID */}
                <div className="card" style={{ padding: 14, display: "flex", flexDirection: "column", gap: 8 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span className="field-label">Active Device ID</span>
                    {identity.exists && identity.nodeId && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => copyWithFeedback(identity.nodeId!, "Device ID", "device-id")}
                      >
                        {copiedKey === "device-id" ? "Copied ✓" : "Copy ID"}
                      </button>
                    )}
                  </div>
                  <div className="mono" style={{ fontSize: 12.5, color: "var(--text-primary)", wordBreak: "break-all" }}>
                    {identity.exists ? identity.nodeId : "No active identity configured yet."}
                  </div>
                </div>

                {/* Saved Identities */}
                <div className="field">
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span className="field-label">Saved Identities ({identities.length})</span>
                    <div style={{ display: "flex", gap: 8 }}>
                      {identity.exists && (
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={idBusy}
                          onClick={() => void handleReplaceIdentity()}
                        >
                          Replace Identity
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => setShowNewForm((v) => !v)}
                      >
                        + New Identity
                      </button>
                    </div>
                  </div>

                  {showNewForm && (
                    <form onSubmit={handleInitIdentity} style={{ display: "flex", gap: 8, marginTop: 4 }}>
                      <input
                        className="input"
                        placeholder="Label (e.g. work, personal)"
                        value={newLabel}
                        onChange={(e) => setNewLabel(e.target.value)}
                      />
                      <button type="submit" className="btn btn-primary shrink-0" disabled={idBusy}>
                        Create
                      </button>
                    </form>
                  )}

                  {identities.length > 0 && (
                    <div className="list-stack" style={{ maxHeight: 220, overflowY: "auto" }}>
                      {identities.map((item) => (
                        <div key={item.id} className="list-row" style={{ gap: 10 }}>
                          <button
                            type="button"
                            disabled={idBusy}
                            onClick={() => void handleSwitchIdentity(item.id)}
                            style={{
                              flex: 1,
                              minWidth: 0,
                              background: "transparent",
                              border: "none",
                              textAlign: "left",
                              cursor: "pointer",
                              color: "inherit",
                              padding: 0,
                              display: "flex",
                              flexDirection: "column",
                            }}
                          >
                            <span style={{ fontSize: 13, fontWeight: 600 }}>
                              {item.active ? "● " : ""}
                              {item.label}
                            </span>
                            <span className="mono truncate" style={{ fontSize: 11.5, color: "var(--text-muted)", maxWidth: "100%" }}>
                              {item.nodeId}
                            </span>
                          </button>
                          <span className="pill pill-emerald shrink-0" style={{ fontSize: 11 }}>
                            {item.backend}
                          </span>
                          {!item.active && (
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm shrink-0"
                              disabled={idBusy}
                              onClick={() => void handleRetireIdentity(item.id)}
                              title="Retire this identity (blocked if still an Owner anywhere)"
                            >
                              Retire
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {replaceReport && (
                  <div
                    className="banner-amber"
                    style={{ padding: 12, display: "flex", flexDirection: "column", gap: 8 }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                      <strong style={{ fontSize: 13 }}>Identity Replaced &amp; Verified</strong>
                      {replaceReport.canRetireOld && !retiredOld && (
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={idBusy}
                          onClick={() => void handleRetireIdentity(replaceReport.oldId)}
                        >
                          Retire Old Identity
                        </button>
                      )}
                      {retiredOld && <span className="pill pill-emerald">Old Retired</span>}
                    </div>
                    <span style={{ fontSize: 12, lineHeight: 1.45 }}>{replaceReport.warning}</span>
                  </div>
                )}

                {createdMnemonic && (
                  <div className="card" style={{ padding: 12, display: "flex", flexDirection: "column", gap: 8 }}>
                    <strong style={{ fontSize: 13 }}>Save Your 24-Word Recovery Phrase</strong>
                    <div className="mono" style={{ fontSize: 12, lineHeight: 1.55, wordBreak: "break-word" }}>
                      {createdMnemonic}
                    </div>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      style={{ alignSelf: "flex-start" }}
                      onClick={() => copyWithFeedback(createdMnemonic, "Recovery Phrase", "created-mnemonic")}
                    >
                      {copiedKey === "created-mnemonic" ? "Copied ✓" : "Copy Phrase"}
                    </button>
                  </div>
                )}

                {/* Reveal Recovery Phrase */}
                {identity.exists && (
                  <div className="card" style={{ padding: 14, display: "flex", flexDirection: "column", gap: 10 }}>
                    <span style={{ fontSize: 13, fontWeight: 600 }}>Recovery Phrase &amp; Key Export</span>
                    <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12.5 }}>
                      <input
                        type="checkbox"
                        checked={confirmReveal}
                        onChange={(e) => setConfirmReveal(e.target.checked)}
                      />
                      <span>I confirm nobody is looking at my screen</span>
                    </label>
                    <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                      <select
                        className="branch-select"
                        value={exportFormat}
                        onChange={(e) => setExportFormat(e.target.value as "mnemonic" | "hex")}
                      >
                        <option value="mnemonic">24-word BIP-39 phrase</option>
                        <option value="hex">Raw 64-char hex seed</option>
                      </select>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={!confirmReveal || idBusy}
                        onClick={() => void handleRevealSecret()}
                      >
                        {settings.useTouchId ? "Verify Touch ID & Reveal" : "Reveal Secret"}
                      </button>
                    </div>
                    {revealedSecret && (
                      <div style={{ display: "flex", flexDirection: "column", gap: 8, paddingTop: 6 }}>
                        <div className="mono" style={{ fontSize: 12.5, padding: 10, borderRadius: 8, background: "var(--bg-elevated)", wordBreak: "break-word" }}>
                          {revealedSecret}
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => copyWithFeedback(revealedSecret, "Recovery Secret", "revealed-secret")}
                          >
                            {copiedKey === "revealed-secret" ? "Copied ✓" : "Copy"}
                          </button>
                          <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
                            Hiding &amp; clearing clipboard in {revealSecondsLeft}s
                          </span>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* Import Identity */}
                <form
                  onSubmit={handleImportIdentity}
                  className="card"
                  style={{ padding: 14, display: "flex", flexDirection: "column", gap: 10 }}
                >
                  <span style={{ fontSize: 13, fontWeight: 600 }}>Import Existing Identity</span>
                  <input
                    className="input"
                    placeholder="Label (optional)"
                    value={importLabel}
                    onChange={(e) => setImportLabel(e.target.value)}
                  />
                  <textarea
                    className="input mono"
                    rows={3}
                    style={{ padding: "10px 12px", resize: "vertical" }}
                    placeholder="Paste 24-word recovery phrase..."
                    value={importInput}
                    onChange={(e) => setImportInput(e.target.value)}
                  />
                  <button type="submit" className="btn btn-primary btn-sm" style={{ alignSelf: "flex-start" }} disabled={idBusy}>
                    Import Recovery Phrase
                  </button>
                </form>
              </>
            )}

            {section === "security" && (
              <>
                <div className="banner-emerald" style={{ fontSize: 12.5 }}>
                  Encryption, branch permission checks, and cryptographic signature verification are always enforced by the Rust engine and cannot be disabled.
                </div>
                <div className="list-row">
                  <span>Auto-lock idle timeout</span>
                  <select
                    className="branch-select"
                    value={settings.autoLockMinutes}
                    onChange={(e) =>
                      set("autoLockMinutes", Number(e.target.value) as 0 | 5 | 15 | 30)
                    }
                  >
                    <option value={0}>Off</option>
                    <option value={5}>5 minutes</option>
                    <option value={15}>15 minutes</option>
                    <option value={30}>30 minutes</option>
                  </select>
                </div>
                <label className="list-row">
                  <span>Lock vault when app sleeps or loses focus</span>
                  <input
                    type="checkbox"
                    checked={settings.lockOnWindowHide}
                    onChange={(e) => set("lockOnWindowHide", e.target.checked)}
                  />
                </label>
                <label className="list-row">
                  <span>Require Touch ID / Mac password for unlock &amp; reveal</span>
                  <input
                    type="checkbox"
                    checked={settings.useTouchId}
                    onChange={(e) => set("useTouchId", e.target.checked)}
                  />
                </label>
                <div className="list-row">
                  <span>Clear revealed recovery phrase &amp; clipboard after</span>
                  <select
                    className="branch-select"
                    value={settings.clipboardClearSeconds}
                    onChange={(e) =>
                      set("clipboardClearSeconds", Number(e.target.value) as 15 | 30 | 60)
                    }
                  >
                    <option value={15}>15 seconds</option>
                    <option value={30}>30 seconds</option>
                    <option value={60}>60 seconds</option>
                  </select>
                </div>
              </>
            )}

            {section === "sync" && (
              <>
                <label className="list-row">
                  <span>Auto-sync in background</span>
                  <input
                    type="checkbox"
                    checked={settings.autoSync}
                    onChange={(e) => set("autoSync", e.target.checked)}
                  />
                </label>
                <div className="list-row">
                  <span>Auto-sync interval</span>
                  <select
                    className="branch-select"
                    value={settings.autoSyncIntervalSecs}
                    onChange={(e) =>
                      set("autoSyncIntervalSecs", Number(e.target.value) as 15 | 30 | 60)
                    }
                  >
                    <option value={15}>Every 15s</option>
                    <option value={30}>Every 30s</option>
                    <option value={60}>Every 60s</option>
                  </select>
                </div>
                <label className="list-row">
                  <span>Pause background sync on metered / offline connections</span>
                  <input
                    type="checkbox"
                    checked={settings.pauseOnMetered}
                    onChange={(e) => set("pauseOnMetered", e.target.checked)}
                  />
                </label>
                {onOpenBackups && (
                  <div className="list-row">
                    <span>Backup servers</span>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => {
                        onClose();
                        onOpenBackups();
                      }}
                    >
                      Open Backups
                    </button>
                  </div>
                )}
              </>
            )}

            {section === "notifications" && (
              <>
                <label className="list-row">
                  <span>Notify on committed snapshots</span>
                  <input
                    type="checkbox"
                    checked={settings.notifyCommits}
                    onChange={(e) => set("notifyCommits", e.target.checked)}
                  />
                </label>
                <label className="list-row">
                  <span>Notify on approvals &amp; team updates</span>
                  <input
                    type="checkbox"
                    checked={settings.notifyApprovals}
                    onChange={(e) => set("notifyApprovals", e.target.checked)}
                  />
                </label>
                <label className="list-row">
                  <span>Notify on sync errors</span>
                  <input
                    type="checkbox"
                    checked={settings.notifySyncErrors}
                    onChange={(e) => set("notifySyncErrors", e.target.checked)}
                  />
                </label>
              </>
            )}

            {section === "shortcuts" && (
              <ShortcutEditor overrides={keybindings} onChangeOverrides={onChangeKeybindings} />
            )}

            {section === "advanced" && (
              <>
                <div className="list-row">
                  <span>App Version</span>
                  <span className="mono">Alpha Desktop v1.0.0</span>
                </div>
                {status && (
                  <>
                    <div className="list-row">
                      <span>Repository Hash (Project ID)</span>
                      <span className="mono">{status.projectIdHex.slice(0, 12)}</span>
                    </div>
                    <div className="list-row">
                      <span>Repository Storage</span>
                      <span className="mono">
                        {status.objectCount} objects · {status.chunkCount} chunks
                      </span>
                    </div>
                  </>
                )}
                {onVerify && (
                  <div className="list-row">
                    <span>Cryptographic Integrity Audit</span>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => {
                        onClose();
                        onVerify();
                      }}
                    >
                      Run Audit
                    </button>
                  </div>
                )}
                <div className="list-row">
                  <span>Diagnostics (secrets removed)</span>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => void handleExportLogs()}
                  >
                    Export &amp; Copy Logs
                  </button>
                </div>
                {diagErr && (
                  <div className="banner-rose mono" style={{ fontSize: 12 }}>
                    {diagErr}
                  </div>
                )}
                {diagText && (
                  <pre
                    className="mono"
                    style={{
                      padding: 12,
                      borderRadius: 8,
                      background: "var(--bg-elevated)",
                      fontSize: 11.5,
                      overflowX: "auto",
                    }}
                  >
                    {diagText}
                  </pre>
                )}
              </>
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
