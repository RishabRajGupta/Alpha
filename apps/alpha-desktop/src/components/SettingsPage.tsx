import { useEffect, useMemo, useState, type ReactNode } from "react";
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
import { Button, Input, Panel, Switch } from "./ui";
import {
  DEFAULT_SETTINGS,
  SECTION_SETTING_KEYS,
  resetSettingsSection,
  type AlphaSettings,
  type SettingsSection,
} from "../settings/useSettings";

function SectionIcon({ id }: { id: SettingsSection }) {
  const common = {
    width: 15,
    height: 15,
    viewBox: "0 0 16 16",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.5,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    style: { flexShrink: 0 },
  };
  switch (id) {
    case "general":
      return <svg {...common}><circle cx="8" cy="8" r="2.2" /><path d="M8 1.8v1.4M8 12.8v1.4M3.6 3.6l1 1M11.4 11.4l1 1M1.8 8h1.4M12.8 8h1.4M3.6 12.4l1-1M11.4 4.6l1-1" /></svg>;
    case "appearance":
      return <svg {...common}><circle cx="8" cy="8" r="5.5" /><path d="M8 2.5a5.5 5.5 0 0 1 0 11V2.5Z" fill="currentColor" fillOpacity="0.25" /></svg>;
    case "editor":
      return <svg {...common}><path d="M5.5 4.5 2 8l3.5 3.5M10.5 4.5 14 8l-3.5 3.5M9 3.5l-2 9" /></svg>;
    case "files":
      return <svg {...common}><path d="M2.2 4.5A1.5 1.5 0 0 1 3.7 3h2.6l1.3 1.5h4.7a1.5 1.5 0 0 1 1.5 1.5v5.5a1.5 1.5 0 0 1-1.5 1.5H3.7a1.5 1.5 0 0 1-1.5-1.5V4.5Z" /></svg>;
    case "vcs":
      return <svg {...common}><circle cx="4.5" cy="4" r="1.7" /><circle cx="11.5" cy="6" r="1.7" /><circle cx="4.5" cy="12" r="1.7" /><path d="M4.5 5.7v4.6M6.2 4.5c2.2.2 3.6.7 4 1.5" /></svg>;
    case "identity":
      return <svg {...common}><circle cx="6" cy="6" r="2.8" /><path d="M8.2 7.8 13.5 13M11.5 11v2" /></svg>;
    case "security":
      return <svg {...common}><path d="M8 2.2 13 4.5v3.7c0 3-2.1 4.9-5 5.6-2.9-.7-5-2.6-5-5.6V4.5L8 2.2Z" /></svg>;
    case "sync":
      return <svg {...common}><path d="M12.5 6.5A4.8 4.8 0 0 0 4 5.2M3.5 9.5A4.8 4.8 0 0 0 12 10.8" /><path d="M3.5 3.5v2.2h2.2M12.5 12.5v-2.2h-2.2" /></svg>;
    case "notifications":
      return <svg {...common}><path d="M4.2 10.8h7.6l-.8-1.4V6.8a3 3 0 1 0-6 0v2.6l-.8 1.4ZM6.8 12.6a1.4 1.4 0 0 0 2.4 0" /></svg>;
    case "shortcuts":
      return <svg {...common}><rect x="1.8" y="3.5" width="12.4" height="9" rx="1.8" /><path d="M4.5 6.5h1M7.5 6.5h1M10.5 6.5h1M5 9.5h6" /></svg>;
    case "advanced":
      return <svg {...common}><path d="M2.5 5h11M2.5 8h11M2.5 11h7" /></svg>;
  }
}

function SettingGroup({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      <h2
        style={{
          margin: "0 2px",
          fontSize: 11.5,
          fontWeight: 600,
          textTransform: "uppercase",
          letterSpacing: "0.05em",
          color: "var(--text-muted)",
        }}
      >
        {title}
      </h2>
      <Panel style={{ padding: 0, gap: 0, overflow: "hidden" }}>{children}</Panel>
    </div>
  );
}

function SettingRow({
  title,
  description,
  control,
  last = false,
}: {
  title: string;
  description: string;
  control: ReactNode;
  last?: boolean;
}) {
  return (
    <div
      style={{
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: 16,
        padding: "12px 16px",
        borderBottom: last ? "none" : "1px solid var(--border-hairline)",
      }}
    >
      <div style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
        <span style={{ fontSize: 13, fontWeight: 500, color: "var(--text-primary)" }}>{title}</span>
        <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>{description}</span>
      </div>
      <div style={{ flexShrink: 0, display: "flex", alignItems: "center", gap: 8 }}>{control}</div>
    </div>
  );
}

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
  { id: "advanced", label: "Advanced", keywords: "storage objects chunks audit verify integrity diagnostics logs version agents claude agy custom command" },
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
  onLeaveAndRemoveRepo?: (removeFromProject: boolean, deleteVault: boolean) => Promise<void>;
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
  onLeaveAndRemoveRepo,
  onOpenBackups,
  onVerify,
  onCopy,
  onClose,
}: Props) {
  const [section, setSection] = useState<SettingsSection>(initialSection ?? "general");
  const [searchQuery, setSearchQuery] = useState("");
  const [confirmResetAll, setConfirmResetAll] = useState(false);
  const [confirmLeaveRepo, setConfirmLeaveRepo] = useState(false);
  const [leaveDeleteVault, setLeaveDeleteVault] = useState(false);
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
  const [newAgentName, setNewAgentName] = useState("");
  const [newAgentCmd, setNewAgentCmd] = useState("");

  useEffect(() => {
    if (!open || !confirmLeaveRepo || !onLeaveAndRemoveRepo) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setConfirmLeaveRepo(false);
      } else if (e.key === "Enter" && !e.shiftKey) {
        const active = document.activeElement as HTMLElement | null;
        if (active?.tagName === "INPUT" && (active as HTMLInputElement).type !== "checkbox") {
          return;
        }
        if (active?.tagName === "BUTTON" && /\bcancel\b/i.test(active.textContent ?? "")) {
          return;
        }
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        const del = leaveDeleteVault;
        setConfirmLeaveRepo(false);
        void onLeaveAndRemoveRepo(true, del);
      }
    };
    window.addEventListener("keydown", onKey, { capture: true });
    return () => window.removeEventListener("keydown", onKey, { capture: true });
  }, [open, confirmLeaveRepo, leaveDeleteVault, onLeaveAndRemoveRepo]);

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
          <Input
            type="search"
            noAutocorrect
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
                  padding: "8px 10px",
                  fontSize: 13,
                  gap: 9,
                }}
                onClick={() => setSection(s.id)}
              >
                <SectionIcon id={s.id} />
                <span className="truncate">{s.label}</span>
              </button>
            );
          })}
          {filteredSections.length === 0 && (
            <span style={{ fontSize: 12, color: "var(--text-muted)", padding: "8px 12px" }}>
              No matching sections
            </span>
          )}
          <div style={{ marginTop: "auto", paddingTop: 12, display: "flex", flexDirection: "column", gap: 6 }}>
            {confirmResetAll ? (
              <div
                style={{
                  padding: 8,
                  borderRadius: "var(--radius-md)",
                  border: "1px solid var(--rose-border)",
                  background: "var(--rose-bg)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 6,
                }}
              >
                <span style={{ fontSize: 11.5, color: "var(--rose-text)", fontWeight: 500 }}>
                  Reset all settings to defaults?
                </span>
                <div style={{ display: "flex", gap: 6 }}>
                  <Button
                    size="sm"
                    variant="secondary"
                    style={{ flex: 1 }}
                    onClick={() => setConfirmResetAll(false)}
                  >
                    Cancel
                  </Button>
                  <Button
                    size="sm"
                    variant="destructive"
                    style={{ flex: 1 }}
                    onClick={() => {
                      onChange(DEFAULT_SETTINGS);
                      onChangeKeybindings({});
                      onChangeSidebarMode("full");
                      void alphaApi.repoSetFolderIconEnabled(true).catch(() => {});
                      setConfirmResetAll(false);
                    }}
                  >
                    Reset
                  </Button>
                </div>
              </div>
            ) : (
              <Button
                variant="ghost"
                size="sm"
                style={{ width: "100%", color: "var(--rose-text)" }}
                onClick={() => setConfirmResetAll(true)}
              >
                Reset All Settings
              </Button>
            )}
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
                <SettingGroup title="Startup &amp; Safety">
                  <SettingRow
                    title="Open last project automatically"
                    description="Reopen the most recent repository folder when Alpha launches."
                    control={
                      <Switch
                        checked={settings.openLastProject}
                        onChange={(v) => set("openLastProject", v)}
                        aria-label="Open last project automatically"
                      />
                    }
                  />
                  <SettingRow
                    title="Restore open editor tabs"
                    description="Reopen previously viewed files after unlocking a repository."
                    control={
                      <Switch
                        checked={settings.restoreTabs}
                        onChange={(v) => set("restoreTabs", v)}
                        aria-label="Restore open editor tabs"
                      />
                    }
                  />
                  <SettingRow
                    title="Confirm before moving files to Trash"
                    description="Prompt before moving repository files into the encrypted Trash."
                    last
                    control={
                      <Switch
                        checked={settings.confirmBeforeDelete}
                        onChange={(v) => set("confirmBeforeDelete", v)}
                        aria-label="Confirm before moving files to Trash"
                      />
                    }
                  />
                </SettingGroup>
                {status && onLeaveAndRemoveRepo && (
                  <SettingGroup title="Repository">
                    <SettingRow
                      title={`Leave "${status.repoName}" & Remove from Project`}
                      description="Immediately disconnects your node from this repo, removes it from Alpha projects, and optionally deletes local .alpha vault data."
                      last={!confirmLeaveRepo}
                      control={
                        <Button
                          variant="destructive"
                          size="sm"
                          onClick={() => {
                            setLeaveDeleteVault(false);
                            setConfirmLeaveRepo((v) => !v);
                          }}
                        >
                          Remove &amp; Leave…
                        </Button>
                      }
                    />
                    {confirmLeaveRepo && (
                      <div
                        style={{
                          padding: 14,
                          borderTop: "1px solid var(--border-hairline)",
                          background: "var(--rose-bg)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 10,
                        }}
                      >
                        <label
                          style={{
                            display: "flex",
                            alignItems: "center",
                            gap: 8,
                            fontSize: 12.5,
                            color: "var(--text-primary)",
                            cursor: "pointer",
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={leaveDeleteVault}
                            onChange={(e) => setLeaveDeleteVault(e.target.checked)}
                          />
                          Also delete local <span className="mono">.alpha</span> vault &amp; keys from disk (keeps working files)
                        </label>
                        <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => setConfirmLeaveRepo(false)}
                          >
                            Cancel
                          </Button>
                          <Button
                            size="sm"
                            variant="destructive"
                            autoFocus
                            onClick={async () => {
                              const del = leaveDeleteVault;
                              setConfirmLeaveRepo(false);
                              await onLeaveAndRemoveRepo(true, del);
                            }}
                          >
                            Confirm Leave &amp; Remove
                          </Button>
                        </div>
                      </div>
                    )}
                  </SettingGroup>
                )}
              </>
            )}

            {section === "appearance" && (
              <>
                <SettingGroup title="Theme">
                  <div style={{ padding: 14, display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: 10 }}>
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
                            background: active ? "var(--accent-bg)" : "var(--bg-canvas)",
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
                </SettingGroup>
                <SettingGroup title="Interface &amp; Layout">
                  <SettingRow
                    title="Accent color"
                    description="Primary highlight color used for active controls and focus rings."
                    control={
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
                    }
                  />
                  <SettingRow
                    title="Interface text size"
                    description="Base UI font size across sidebars, panels, and toolbars."
                    control={
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
                        <input
                          type="range"
                          min={13}
                          max={16}
                          step={0.5}
                          style={{ width: 110 }}
                          value={settings.uiTextSize}
                          onChange={(e) => set("uiTextSize", Number(e.target.value))}
                        />
                        <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", minWidth: 36, textAlign: "right" }}>
                          {settings.uiTextSize}px
                        </span>
                      </div>
                    }
                  />
                  <SettingRow
                    title="Interface font weight"
                    description="Switch between Regular (400) and Medium (500) UI labels."
                    control={
                      <select
                        className="branch-select"
                        value={settings.uiFontWeight}
                        onChange={(e) => set("uiFontWeight", Number(e.target.value) as 400 | 500)}
                      >
                        <option value={400}>Regular (400)</option>
                        <option value={500}>Medium (500)</option>
                      </select>
                    }
                  />
                  <SettingRow
                    title="Density"
                    description="Adjust list row and panel padding for comfortable or compact layouts."
                    control={
                      <select
                        className="branch-select"
                        value={settings.density}
                        onChange={(e) => set("density", e.target.value as AlphaSettings["density"])}
                      >
                        <option value="comfortable">Comfortable</option>
                        <option value="compact">Compact</option>
                      </select>
                    }
                  />
                  <SettingRow
                    title="Sidebar mode"
                    description="Display full labels, icon-only rail, or hide the left sidebar."
                    control={
                      <select
                        className="branch-select"
                        value={sidebarMode}
                        onChange={(e) => onChangeSidebarMode(e.target.value as SidebarMode)}
                      >
                        <option value="full">Full</option>
                        <option value="icons">Icons Only</option>
                        <option value="hidden">Hidden</option>
                      </select>
                    }
                  />
                  <SettingRow
                    title="Reduce motion"
                    description="Minimize UI transitions and view entrance animations."
                    control={
                      <Switch
                        checked={settings.reduceMotion}
                        onChange={(v) => set("reduceMotion", v)}
                        aria-label="Reduce motion"
                      />
                    }
                  />
                  <SettingRow
                    title="Gray folder icon for repositories"
                    description="Show a gray Alpha folder badge in macOS Finder without replacing user-set icons."
                    last
                    control={
                      <Switch
                        checked={settings.folderIconEnabled}
                        onChange={(v) => {
                          set("folderIconEnabled", v);
                          let recentPaths: string[] = [];
                          try {
                            const raw = localStorage.getItem("alpha.recentPaths.v1");
                            if (raw) recentPaths = JSON.parse(raw) as string[];
                          } catch {
                            recentPaths = [];
                          }
                          void alphaApi.repoSetFolderIconEnabled(v, recentPaths).catch(() => {});
                        }}
                        aria-label="Gray folder icon for repositories"
                      />
                    }
                  />
                </SettingGroup>
              </>
            )}

            {section === "editor" && (
              <>
                <SettingGroup title="Typography">
                  <SettingRow
                    title="Editor font"
                    description="Monospace font family used in the code editor and diff viewer."
                    control={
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
                    }
                  />
                  <SettingRow
                    title="Editor font size"
                    description="Code editor text size in pixels."
                    control={
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
                        <input
                          type="range"
                          min={12}
                          max={20}
                          step={0.5}
                          style={{ width: 110 }}
                          value={settings.editorFontSize}
                          onChange={(e) => set("editorFontSize", Number(e.target.value))}
                        />
                        <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", minWidth: 36, textAlign: "right" }}>
                          {settings.editorFontSize}px
                        </span>
                      </div>
                    }
                  />
                  <SettingRow
                    title="Line height"
                    description="Vertical spacing between lines of code."
                    last
                    control={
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
                    }
                  />
                </SettingGroup>
                <SettingGroup title="Formatting &amp; Saving">
                  <SettingRow
                    title="Tab width"
                    description="Number of spaces per indentation level."
                    control={
                      <select
                        className="branch-select"
                        value={settings.tabWidth}
                        onChange={(e) => set("tabWidth", Number(e.target.value) as 2 | 4)}
                      >
                        <option value={2}>2 spaces</option>
                        <option value={4}>4 spaces</option>
                      </select>
                    }
                  />
                  <SettingRow
                    title="Indent with spaces"
                    description="Insert spaces instead of literal tab characters."
                    control={
                      <Switch
                        checked={settings.indentWithSpaces}
                        onChange={(v) => set("indentWithSpaces", v)}
                        aria-label="Indent with spaces"
                      />
                    }
                  />
                  <SettingRow
                    title="Word wrap"
                    description="Wrap long lines to fit the editor width."
                    control={
                      <Switch
                        checked={settings.wordWrap}
                        onChange={(v) => set("wordWrap", v)}
                        aria-label="Word wrap"
                      />
                    }
                  />
                  <SettingRow
                    title="Line numbers"
                    description="Show the line-number gutter beside code."
                    control={
                      <Switch
                        checked={settings.lineNumbers}
                        onChange={(v) => set("lineNumbers", v)}
                        aria-label="Line numbers"
                      />
                    }
                  />
                  <SettingRow
                    title="Auto-save edited files"
                    description="Write buffered changes to disk automatically after you stop typing."
                    control={
                      <Switch
                        checked={settings.autoSave}
                        onChange={(v) => set("autoSave", v)}
                        aria-label="Auto-save edited files"
                      />
                    }
                  />
                  <SettingRow
                    title="Auto-save delay"
                    description="Idle wait time before writing dirty buffers to disk."
                    control={
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
                        <input
                          type="range"
                          min={500}
                          max={4000}
                          step={250}
                          style={{ width: 110 }}
                          value={settings.autoSaveDelayMs}
                          onChange={(e) => set("autoSaveDelayMs", Number(e.target.value))}
                        />
                        <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", minWidth: 46, textAlign: "right" }}>
                          {settings.autoSaveDelayMs}ms
                        </span>
                      </div>
                    }
                  />
                  <SettingRow
                    title="Trim trailing spaces on save"
                    description="Strip trailing whitespace from lines when saving."
                    control={
                      <Switch
                        checked={settings.trimTrailingSpaces}
                        onChange={(v) => set("trimTrailingSpaces", v)}
                        aria-label="Trim trailing spaces on save"
                      />
                    }
                  />
                  <SettingRow
                    title="Line endings"
                    description="Normalize line endings when saving files."
                    last
                    control={
                      <select
                        className="branch-select"
                        value={settings.lineEndings}
                        onChange={(e) => set("lineEndings", e.target.value as "lf" | "crlf")}
                      >
                        <option value="lf">LF (macOS / Linux)</option>
                        <option value="crlf">CRLF (Windows)</option>
                      </select>
                    }
                  />
                </SettingGroup>
              </>
            )}

            {section === "files" && (
              <>
                <SettingGroup title="Explorer &amp; Trash">
                  <SettingRow
                    title="Show hidden dotfiles in tree"
                    description="Display files and folders starting with a dot in the file explorer."
                    control={
                      <Switch
                        checked={settings.showHiddenFiles}
                        onChange={(v) => set("showHiddenFiles", v)}
                        aria-label="Show hidden dotfiles in tree"
                      />
                    }
                  />
                  <SettingRow
                    title="Explorer ignore patterns"
                    description="Comma-separated names or *.ext patterns hidden from the file tree."
                    control={
                      <Input
                        noAutocorrect
                        className="mono"
                        style={{ width: 240 }}
                        placeholder="*.log, node_modules, target"
                        value={settings.ignorePatterns}
                        onChange={(e) => set("ignorePatterns", e.target.value)}
                      />
                    }
                  />
                  <SettingRow
                    title="Trash retention"
                    description="How long deleted files remain recoverable in the repository Trash."
                    last
                    control={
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
                    }
                  />
                </SettingGroup>
                <SettingGroup title="Default App Per File Type">
                  <div style={{ padding: 14, display: "flex", flexDirection: "column", gap: 10 }}>
                    <form onSubmit={handleAddDefaultApp} style={{ display: "flex", gap: 8 }}>
                      <Input
                        noAutocorrect
                        className="mono"
                        style={{ width: 110 }}
                        placeholder="ext (e.g. pdf)"
                        value={newExt}
                        onChange={(e) => setNewExt(e.target.value)}
                      />
                      <Input
                        noAutocorrect
                        style={{ flex: 1 }}
                        placeholder="Mac app name (e.g. Preview)"
                        value={newAppName}
                        onChange={(e) => setNewAppName(e.target.value)}
                      />
                      <Button type="submit" variant="secondary" size="sm">
                        Add
                      </Button>
                    </form>
                    {Object.entries(settings.defaultApps).length > 0 && (
                      <div className="list-stack">
                        {Object.entries(settings.defaultApps).map(([ext, app]) => (
                          <div key={ext} className="list-row">
                            <span className="mono">.{ext} → {app}</span>
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => {
                                const next = { ...settings.defaultApps };
                                delete next[ext];
                                set("defaultApps", next);
                              }}
                            >
                              Remove
                            </Button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </SettingGroup>
              </>
            )}

            {section === "vcs" && (
              <SettingGroup title="Commits &amp; Diff">
                <SettingRow
                  title="Default branch name"
                  description="Initial branch name suggested when creating new branches."
                  control={
                    <Input
                      noAutocorrect
                      className="mono"
                      style={{ width: 160 }}
                      value={settings.defaultBranch}
                      onChange={(e) => set("defaultBranch", e.target.value)}
                    />
                  }
                />
                <SettingRow
                  title="Commit review dialog"
                  description="Preview changed files and diffs before committing a snapshot."
                  control={
                    <Switch
                      checked={settings.commitReview}
                      onChange={(v) => set("commitReview", v)}
                      aria-label="Commit review dialog"
                    />
                  }
                />
                <SettingRow
                  title="Diff view style"
                  description="Display file changes unified inline or side-by-side."
                  last
                  control={
                    <select
                      className="branch-select"
                      value={settings.diffStyle}
                      onChange={(e) => set("diffStyle", e.target.value as "unified" | "split")}
                    >
                      <option value="unified">Unified</option>
                      <option value="split">Side-by-side</option>
                    </select>
                  }
                />
              </SettingGroup>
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
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
                      <span style={{ fontSize: 12.5 }}>I confirm nobody is looking at my screen</span>
                      <Switch
                        checked={confirmReveal}
                        onChange={setConfirmReveal}
                        aria-label="Confirm nobody is looking at screen"
                      />
                    </div>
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
                <SettingGroup title="Vault Locking &amp; Authentication">
                  <SettingRow
                    title="Auto-lock idle timeout"
                    description="Lock the unlocked repository automatically after inactivity."
                    control={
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
                    }
                  />
                  <SettingRow
                    title="Lock vault when app hides"
                    description="Zeroize in-memory keys when the window loses focus or sleeps."
                    control={
                      <Switch
                        checked={settings.lockOnWindowHide}
                        onChange={(v) => set("lockOnWindowHide", v)}
                        aria-label="Lock vault when app hides"
                      />
                    }
                  />
                  <SettingRow
                    title="Require Touch ID or Mac password"
                    description="Prompt macOS authentication before unlocking or revealing recovery keys."
                    control={
                      <Switch
                        checked={settings.useTouchId}
                        onChange={(v) => set("useTouchId", v)}
                        aria-label="Require Touch ID or Mac password"
                      />
                    }
                  />
                  <SettingRow
                    title="Clear revealed phrase &amp; clipboard"
                    description="Automatically hide revealed recovery keys and clear matching clipboard text."
                    last
                    control={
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
                    }
                  />
                </SettingGroup>
              </>
            )}

            {section === "sync" && (
              <SettingGroup title="Background Replication">
                <SettingRow
                  title="Auto-sync in background"
                  description="Periodically pull encrypted updates from configured backup peers."
                  control={
                    <Switch
                      checked={settings.autoSync}
                      onChange={(v) => set("autoSync", v)}
                      aria-label="Auto-sync in background"
                    />
                  }
                />
                <SettingRow
                  title="Auto-sync interval"
                  description="How often the background worker checks backup peers for updates."
                  control={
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
                  }
                />
                <SettingRow
                  title="Pause on metered or offline links"
                  description="Skip background sync when the network reports offline."
                  last={!onOpenBackups}
                  control={
                    <Switch
                      checked={settings.pauseOnMetered}
                      onChange={(v) => set("pauseOnMetered", v)}
                      aria-label="Pause on metered or offline links"
                    />
                  }
                />
                {onOpenBackups && (
                  <SettingRow
                    title="Backup servers"
                    description="Manage peer replicas and durability verification."
                    last
                    control={
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => {
                          onClose();
                          onOpenBackups();
                        }}
                      >
                        Open Backups
                      </Button>
                    }
                  />
                )}
              </SettingGroup>
            )}

            {section === "notifications" && (
              <SettingGroup title="Toast Notifications">
                <SettingRow
                  title="Committed snapshots"
                  description="Show confirmation when a snapshot is committed."
                  control={
                    <Switch
                      checked={settings.notifyCommits}
                      onChange={(v) => set("notifyCommits", v)}
                      aria-label="Notify on committed snapshots"
                    />
                  }
                />
                <SettingRow
                  title="Approvals &amp; team updates"
                  description="Notify when change requests or team policies are updated."
                  control={
                    <Switch
                      checked={settings.notifyApprovals}
                      onChange={(v) => set("notifyApprovals", v)}
                      aria-label="Notify on approvals and team updates"
                    />
                  }
                />
                <SettingRow
                  title="Sync errors"
                  description="Show alerts when background replication or peer connections fail."
                  last
                  control={
                    <Switch
                      checked={settings.notifySyncErrors}
                      onChange={(v) => set("notifySyncErrors", v)}
                      aria-label="Notify on sync errors"
                    />
                  }
                />
              </SettingGroup>
            )}

            {section === "shortcuts" && (
              <ShortcutEditor overrides={keybindings} onChangeOverrides={onChangeKeybindings} />
            )}

            {section === "advanced" && (
              <>
                <SettingGroup title="Diagnostics &amp; Storage">
                  <SettingRow
                    title="App version"
                    description="Current Alpha Desktop release build."
                    control={<span className="mono">Alpha Desktop v1.0.0</span>}
                  />
                  {status && (
                    <>
                      <SettingRow
                        title="Repository Hash (Project ID)"
                        description="Public identifier for the active encrypted repository."
                        control={<span className="mono">{status.projectIdHex.slice(0, 12)}</span>}
                      />
                      <SettingRow
                        title="Repository Storage"
                        description="Encrypted objects and content-defined chunks stored locally."
                        control={
                          <span className="mono">
                            {status.objectCount} objects · {status.chunkCount} chunks
                          </span>
                        }
                      />
                    </>
                  )}
                  {onVerify && (
                    <SettingRow
                      title="Cryptographic Integrity Audit"
                      description="Verify ref-log signatures and encrypted DAG integrity."
                      control={
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => {
                            onClose();
                            onVerify();
                          }}
                        >
                          Run Audit
                        </Button>
                      }
                    />
                  )}
                  <SettingRow
                    title="Diagnostics (secrets removed)"
                    description="Copy sanitized repository metadata without keys or filenames."
                    last
                    control={
                      <Button
                        variant="primary"
                        size="sm"
                        onClick={() => void handleExportLogs()}
                      >
                        Export &amp; Copy Logs
                      </Button>
                    }
                  />
                </SettingGroup>
                <SettingGroup title="Terminal & Coding Agents">
                  <SettingRow
                    title="Terminal Launcher"
                    description="System Default Terminal opens macOS Terminal.app immediately; Built-in runs xterm inside Alpha."
                    control={
                      <select
                        className="branch-select"
                        value={settings.terminalMode}
                        onChange={(e) =>
                          set(
                            "terminalMode",
                            e.target.value as AlphaSettings["terminalMode"]
                          )
                        }
                      >
                        <option value="system">System Default Terminal (Recommended)</option>
                        <option value="builtin">Built-in Alpha Terminal</option>
                      </select>
                    }
                  />
                  <div style={{ padding: 14, display: "flex", flexDirection: "column", gap: 10 }}>
                    <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      Configure extra CLI agents launched in your chosen terminal. Each CLI manages its own login; Alpha stores no API keys.
                    </span>
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        const name = newAgentName.trim();
                        const command = newAgentCmd.trim();
                        if (!name || !command) return;
                        const id = `custom-${Date.now()}`;
                        set("customAgents", [...(settings.customAgents ?? []), { id, name, command }]);
                        setNewAgentName("");
                        setNewAgentCmd("");
                      }}
                      style={{ display: "flex", gap: 8 }}
                    >
                      <Input
                        noAutocorrect
                        placeholder="Display name (e.g. Codex CLI)"
                        value={newAgentName}
                        onChange={(e) => setNewAgentName(e.target.value)}
                        style={{ width: 180 }}
                      />
                      <Input
                        noAutocorrect
                        className="mono"
                        placeholder="Command on PATH (e.g. codex)"
                        value={newAgentCmd}
                        onChange={(e) => setNewAgentCmd(e.target.value)}
                        style={{ flex: 1 }}
                      />
                      <Button type="submit" variant="secondary" size="sm">
                        Add
                      </Button>
                    </form>
                    {(settings.customAgents ?? []).length > 0 && (
                      <div className="list-stack">
                        {(settings.customAgents ?? []).map((ag) => (
                          <div key={ag.id} className="list-row">
                            <span>
                              <strong>{ag.name}</strong>{" "}
                              <span className="mono" style={{ color: "var(--text-muted)", fontSize: 12 }}>
                                ({ag.command})
                              </span>
                            </span>
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() =>
                                set(
                                  "customAgents",
                                  (settings.customAgents ?? []).filter((x) => x.id !== ag.id)
                                )
                              }
                            >
                              Remove
                            </Button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </SettingGroup>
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
