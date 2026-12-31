import { useCallback, useEffect, useState } from "react";
import { alphaApi } from "../../api/tauri";
import type {
  ActiveContributions,
  ExtensionPreview,
  InstalledExtension,
} from "../../types/alpha";
import { DiscoverView } from "./DiscoverView";
import { ExtensionDetailDrawer } from "./ExtensionDetailDrawer";
import { ImportFromGithubModal } from "./ImportFromGithubModal";
import { InstalledView } from "./InstalledView";

interface Props {
  activeThemeKey: string | null;
  contributions: ActiveContributions | null;
  githubModalOpen: boolean;
  onSetGithubModalOpen: (open: boolean) => void;
  onApplyTheme: (themeKey: string | null) => void;
  onContributionsChanged: () => Promise<void>;
  onNotify: (kind: "success" | "warning" | "error", title: string, detail?: string) => void;
  onError: (title: string, err: unknown) => void;
}

export function ExtensionsView({
  activeThemeKey,
  contributions,
  githubModalOpen,
  onSetGithubModalOpen,
  onApplyTheme,
  onContributionsChanged,
  onNotify,
  onError,
}: Props) {
  const [subTab, setSubTab] = useState<"installed" | "discover">("installed");
  const [installed, setInstalled] = useState<InstalledExtension[]>([]);
  const [catalogUrl, setCatalogUrl] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<ExtensionPreview | null>(null);
  const [inspectedExt, setInspectedExt] = useState<InstalledExtension | null>(null);

  const loadLocal = useCallback(async () => {
    setLoading(true);
    try {
      const [list, cat] = await Promise.all([
        alphaApi.listInstalledExtensions(),
        alphaApi.getCatalogUrl(),
      ]);
      setInstalled(list);
      setCatalogUrl(cat);
    } catch (err) {
      onError("Failed to load extensions", err);
    } finally {
      setLoading(false);
    }
  }, [onError]);

  useEffect(() => {
    void loadLocal();
  }, [loadLocal]);

  const handleConfirmInstall = async (token: string) => {
    setBusy(true);
    try {
      const rec = await alphaApi.confirmExtensionInstall(token);
      setPreview(null);
      await loadLocal();
      await onContributionsChanged();
      onNotify("success", `Installed ${rec.displayName}`, `v${rec.version} (${rec.id})`);
      setSubTab("installed");
    } catch (err) {
      onError("Install failed", err);
    } finally {
      setBusy(false);
    }
  };

  const handleCancelInstall = async (token: string) => {
    setPreview(null);
    try {
      await alphaApi.cancelExtensionInstall(token);
    } catch {
      // ignore cancel cleanup errors
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 12,
          flexWrap: "wrap",
          paddingBottom: 12,
          borderBottom: "1px solid var(--border-hairline)",
        }}
      >
        <div>
          <h1 className="card-title" style={{ margin: 0, fontSize: 16 }}>
            Extensions (Declarative v1)
          </h1>
          <p className="card-subtitle" style={{ marginTop: 2 }}>
            Themes, snippets, and safe navigation commands — zero third-party code execution
          </p>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div className="segmented" style={{ width: 210 }}>
            <button
              type="button"
              className={subTab === "installed" ? "active" : ""}
              onClick={() => setSubTab("installed")}
            >
              Installed ({installed.length})
            </button>
            <button
              type="button"
              className={subTab === "discover" ? "active" : ""}
              onClick={() => setSubTab("discover")}
            >
              Discover
            </button>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => onSetGithubModalOpen(true)}
          >
            Import from GitHub
          </button>
        </div>
      </div>

      {contributions && contributions.conflicts.length > 0 && (
        <div className="banner-amber" style={{ padding: "10px 12px", fontSize: 12.5, display: "flex", flexDirection: "column", gap: 4 }}>
          <strong>Keybinding Conflicts ({contributions.conflicts.length})</strong>
          {contributions.conflicts.map((c, idx) => (
            <span key={idx}>
              <span className="mono">{c.key}</span>: {c.winnerExtensionId} ({c.winnerCommand}) kept over {c.loserExtensionId} ({c.loserCommand}) — {c.reason}
            </span>
          ))}
        </div>
      )}

      {loading && subTab === "installed" ? (
        <div className="empty-state">Loading installed extensions…</div>
      ) : subTab === "installed" ? (
        <InstalledView
          extensions={installed}
          contributions={contributions}
          activeThemeKey={activeThemeKey}
          busy={busy}
          onToggleEnabled={async (id, enabled) => {
            setBusy(true);
            try {
              await alphaApi.setExtensionEnabled(id, enabled);
              await loadLocal();
              await onContributionsChanged();
            } catch (err) {
              onError("Update failed", err);
            } finally {
              setBusy(false);
            }
          }}
          onTogglePinned={async (id, pinned) => {
            setBusy(true);
            try {
              await alphaApi.setExtensionPinned(id, pinned);
              await loadLocal();
            } catch (err) {
              onError("Pin update failed", err);
            } finally {
              setBusy(false);
            }
          }}
          onUninstall={async (id) => {
            setBusy(true);
            try {
              await alphaApi.uninstallExtension(id);
              await loadLocal();
              await onContributionsChanged();
              onNotify("success", `Uninstalled ${id}`);
            } catch (err) {
              onError("Uninstall failed", err);
            } finally {
              setBusy(false);
            }
          }}
          onCheckUpdates={async (id) => {
            setBusy(true);
            try {
              const res = await alphaApi.checkExtensionUpdates(id);
              if (res.updateAvailable) {
                const prev = await alphaApi.prepareRegistryExtension(
                  res.source,
                  res.id,
                  res.latestVersion
                );
                setPreview(prev);
              } else {
                onNotify("success", `${id} is up to date`, `v${res.currentVersion}`);
              }
            } catch (err) {
              onError("Update check failed", err);
            } finally {
              setBusy(false);
            }
          }}
          onApplyTheme={onApplyTheme}
          onInspect={(ext) => setInspectedExt(ext)}
        />
      ) : (
        <DiscoverView
          busy={busy}
          catalogUrl={catalogUrl}
          onSaveCatalogUrl={async (url) => {
            await alphaApi.setCatalogUrl(url);
            setCatalogUrl(url);
            onNotify("success", url ? "Saved custom catalog URL" : "Cleared custom catalog URL");
          }}
          onPreviewReady={(p) => setPreview(p)}
          onError={onError}
        />
      )}

      <ImportFromGithubModal
        open={githubModalOpen}
        busy={busy}
        onClose={() => onSetGithubModalOpen(false)}
        onImport={async (url, gitRef, asset) => {
          setBusy(true);
          try {
            const p = await alphaApi.importGithubExtension(url, gitRef, asset);
            onSetGithubModalOpen(false);
            setPreview(p);
          } catch (err) {
            onError("GitHub import failed", err);
          } finally {
            setBusy(false);
          }
        }}
      />

      {preview && (
        <ExtensionDetailDrawer
          mode="preview"
          preview={preview}
          busy={busy}
          onConfirm={handleConfirmInstall}
          onCancel={handleCancelInstall}
        />
      )}

      {inspectedExt && (
        <ExtensionDetailDrawer
          mode="installed"
          extension={inspectedExt}
          onClose={() => setInspectedExt(null)}
        />
      )}
    </div>
  );
}
