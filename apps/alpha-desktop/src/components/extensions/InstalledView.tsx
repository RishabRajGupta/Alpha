import { useState } from "react";
import type { ActiveContributions, InstalledExtension } from "../../types/alpha";

interface Props {
  extensions: InstalledExtension[];
  contributions: ActiveContributions | null;
  activeThemeKey: string | null;
  busy: boolean;
  onToggleEnabled: (id: string, enabled: boolean) => Promise<void>;
  onTogglePinned: (id: string, pinned: boolean) => Promise<void>;
  onUninstall: (id: string) => Promise<void>;
  onCheckUpdates: (id: string) => Promise<void>;
  onApplyTheme: (themeKey: string | null) => void;
  onInspect: (ext: InstalledExtension) => void;
}

export function InstalledView({
  extensions,
  contributions,
  activeThemeKey,
  busy,
  onToggleEnabled,
  onTogglePinned,
  onUninstall,
  onCheckUpdates,
  onApplyTheme,
  onInspect,
}: Props) {
  const [confirmUninstallId, setConfirmUninstallId] = useState<string | null>(null);

  if (extensions.length === 0) {
    return (
      <div className="empty-state">
        No extensions installed yet. Switch to <strong>Discover</strong> or click{" "}
        <strong>Import from GitHub</strong> to add declarative themes, snippets, or commands.
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {activeThemeKey && (
        <div className="list-row" style={{ padding: "8px 12px" }}>
          <span style={{ fontSize: 12.5 }}>
            Active Extension Theme: <span className="mono">{activeThemeKey}</span>
          </span>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => onApplyTheme(null)}
          >
            Restore Default Theme
          </button>
        </div>
      )}

      <div className="list-stack">
        {extensions.map((ext) => {
          const extThemes = (contributions?.themes ?? []).filter(
            (t) => t.extensionId === ext.id
          );
          const isRegistry = ext.source === "openvsx" || ext.source === "catalog";
          return (
            <div
              key={ext.id}
              className="card"
              style={{
                padding: 14,
                display: "flex",
                flexDirection: "column",
                gap: 10,
                opacity: ext.enabled ? 1 : 0.72,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12, flexWrap: "wrap" }}>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span style={{ fontWeight: 600, fontSize: 14 }}>{ext.displayName}</span>
                    <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      {ext.id} · v{ext.version}
                    </span>
                    <span className={`pill ${ext.enabled ? "pill-emerald" : ""}`} style={{ fontSize: 11 }}>
                      {ext.enabled ? "Enabled" : "Disabled"}
                    </span>
                    {ext.pinned && (
                      <span className="pill pill-amber" style={{ fontSize: 11 }}>
                        Pinned
                      </span>
                    )}
                  </div>
                  {ext.description && (
                    <p style={{ margin: "4px 0 0", fontSize: 12.5, color: "var(--text-secondary)" }}>
                      {ext.description}
                    </p>
                  )}
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={busy}
                    onClick={() => void onToggleEnabled(ext.id, !ext.enabled)}
                  >
                    {ext.enabled ? "Disable" : "Enable"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={busy}
                    onClick={() => void onTogglePinned(ext.id, !ext.pinned)}
                  >
                    {ext.pinned ? "Unpin" : "Pin"}
                  </button>
                  {isRegistry && (
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={busy || ext.pinned}
                      title={ext.pinned ? "Unpin before checking for updates" : "Check registry for updates"}
                      onClick={() => void onCheckUpdates(ext.id)}
                    >
                      Check Updates
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => onInspect(ext)}
                  >
                    Details
                  </button>
                  {confirmUninstallId === ext.id ? (
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        style={{ background: "var(--rose-text)" }}
                        disabled={busy}
                        onClick={() => {
                          setConfirmUninstallId(null);
                          void onUninstall(ext.id);
                        }}
                      >
                        Confirm Remove
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => setConfirmUninstallId(null)}
                      >
                        Cancel
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={busy}
                      onClick={() => setConfirmUninstallId(ext.id)}
                    >
                      Uninstall
                    </button>
                  )}
                </div>
              </div>

              {ext.enabled && extThemes.length > 0 && (
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <span style={{ fontSize: 12, color: "var(--text-muted)" }}>Themes:</span>
                  {extThemes.map((t) => {
                    const key = `${ext.id}:${t.theme.id}`;
                    const isApplied = activeThemeKey === key;
                    return (
                      <button
                        key={key}
                        type="button"
                        className={`btn btn-sm ${isApplied ? "btn-primary" : "btn-secondary"}`}
                        onClick={() => onApplyTheme(isApplied ? null : key)}
                      >
                        {isApplied ? `✓ ${t.theme.label}` : `Apply ${t.theme.label}`}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
