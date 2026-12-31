import { open } from "@tauri-apps/plugin-dialog";
import { useEffect, useMemo, useState } from "react";
import { AlphaLogo } from "./AlphaLogo";
import { alphaApi } from "../api/tauri";
import type { IdentityStatus, ProjectIndexItem } from "../types/alpha";

interface Props {
  recentPaths: string[];
  projects: ProjectIndexItem[];
  identity: IdentityStatus;
  busy: boolean;
  logoVariant?: "dark" | "light";
  onUnlock: (path: string, passphrase: string) => Promise<void>;
  onInit: (
    path: string,
    passphrase: string,
    rMin: number,
    acceptSingleCopy: boolean
  ) => Promise<void>;
  onJoin: (ticket: string, targetDir: string, passphrase: string) => Promise<void>;
  onCreateIdentity: (optionalKeyHex?: string) => Promise<void>;
  onOpenIdentitySettings: () => void;
  onOpenSettings: () => void;
  onRemoveProject?: (targetPath: string, name: string, deleteVault: boolean) => Promise<void>;
}

export function UnlockScreen({
  recentPaths,
  projects,
  identity,
  busy,
  logoVariant = "dark",
  onUnlock,
  onInit,
  onJoin,
  onCreateIdentity,
  onOpenIdentitySettings,
  onOpenSettings,
  onRemoveProject,
}: Props) {
  const cleanProjects = useMemo(
    () => projects.filter((p) => !p.name.startsWith(".tmp")),
    [projects]
  );

  const [mode, setMode] = useState<"open" | "init" | "join">(
    cleanProjects.length > 0 || recentPaths.length > 0 ? "open" : "init"
  );
  const [path, setPath] = useState(cleanProjects[0]?.localPath ?? recentPaths[0] ?? "");
  const [ticket, setTicket] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [rMin, setRMin] = useState(1);
  const [acceptSingleCopy, setAcceptSingleCopy] = useState(true);
  const [importKey, setImportKey] = useState("");
  const [showImport, setShowImport] = useState(false);
  const [isIdentityWrapped, setIsIdentityWrapped] = useState(false);
  const [removeTarget, setRemoveTarget] = useState<{ path: string; name: string } | null>(null);
  const [deleteVaultOnRemove, setDeleteVaultOnRemove] = useState(false);

  useEffect(() => {
    if (!removeTarget || !onRemoveProject) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setRemoveTarget(null);
      } else if (e.key === "Enter" && !busy && !e.shiftKey) {
        const active = document.activeElement as HTMLElement | null;
        if (active?.tagName === "BUTTON" && /\bcancel\b/i.test(active.textContent ?? "")) {
          return;
        }
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        const target = removeTarget;
        const del = deleteVaultOnRemove;
        setRemoveTarget(null);
        void onRemoveProject(target.path, target.name, del).then(() => {
          if (path === target.path) setPath("");
        });
      }
    };
    window.addEventListener("keydown", onKey, { capture: true });
    return () => window.removeEventListener("keydown", onKey, { capture: true });
  }, [removeTarget, deleteVaultOnRemove, onRemoveProject, busy, path]);

  useEffect(() => {
    let cancelled = false;
    if (mode !== "open" || !path.trim()) {
      setIsIdentityWrapped(false);
      return;
    }
    alphaApi
      .repoIsIdentityWrapped(path.trim())
      .then((wrapped) => {
        if (!cancelled) setIsIdentityWrapped(wrapped);
      })
      .catch(() => {
        if (!cancelled) setIsIdentityWrapped(false);
      });
    return () => {
      cancelled = true;
    };
  }, [mode, path]);

  const browseFolder = async () => {
    try {
      const selected = await open({ directory: true, multiple: false });
      if (typeof selected === "string" && selected.trim()) {
        setPath(selected);
      }
    } catch {
      // Cancelled or unavailable outside Tauri
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy || !path.trim()) return;
    try {
      if (mode === "open") {
        if (!isIdentityWrapped && !passphrase) return;
        await onUnlock(path.trim(), isIdentityWrapped ? "" : passphrase);
      } else if (mode === "init") {
        if (!identity.hasIdentity && !passphrase) return;
        await onInit(path.trim(), passphrase, rMin, acceptSingleCopy);
      } else {
        if (!ticket.trim() || !passphrase) return;
        await onJoin(ticket.trim(), path.trim(), passphrase);
      }
      setPassphrase("");
    } catch {
      // Errors are handled and surfaced by caller.
    }
  };

  const actions: {
    id: "open" | "init" | "join";
    title: string;
    desc: string;
    icon: React.ReactNode;
  }[] = [
    {
      id: "open",
      title: "Open Repository",
      desc: "Open a local or recent project",
      icon: (
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
          <path d="M3 6.5h6l2 2h10v9.5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6.5Z" />
        </svg>
      ),
    },
    {
      id: "init",
      title: "Create New Repository",
      desc: "Start a new encrypted project",
      icon: (
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="9" />
          <path d="M12 8v8M8 12h8" />
        </svg>
      ),
    },
    {
      id: "join",
      title: "Join Shared Repository",
      desc: "Clone from a teammate's invite",
      icon: (
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
          <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" />
          <circle cx="9" cy="7" r="4" />
          <path d="M19 8v6M22 11h-6" />
        </svg>
      ),
    },
  ];

  return (
    <div className="unlock-wrap">
      <div
        className="unlock-card"
        style={{
          maxWidth: 980,
          minHeight: 560,
          padding: 0,
          overflow: "hidden",
          display: "grid",
          gridTemplateColumns: "350px 1fr",
          gap: 0,
        }}
      >
        {/* Left Hero & Navigation Column */}
        <aside
          style={{
            background: "rgba(9, 9, 11, 0.72)",
            borderRight: "1px solid var(--border-hairline)",
            padding: 28,
            display: "flex",
            flexDirection: "column",
            gap: 24,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
            <AlphaLogo size={48} variant={logoVariant} />
            <div>
              <h1 className="view-title" style={{ fontSize: 24, letterSpacing: "-0.03em" }}>
                Alpha
              </h1>
              <p style={{ margin: "2px 0 0", fontSize: 13, color: "var(--text-secondary)" }}>
                Encrypted version control
              </p>
            </div>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {actions.map((act) => {
              const active = mode === act.id;
              return (
                <button
                  key={act.id}
                  type="button"
                  onClick={() => setMode(act.id)}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 12,
                    padding: "13px 14px",
                    borderRadius: "var(--radius-lg)",
                    textAlign: "left",
                    background: active ? "rgba(99, 102, 241, 0.14)" : "rgba(255, 255, 255, 0.025)",
                    border: active
                      ? "1px solid rgba(129, 140, 248, 0.45)"
                      : "1px solid var(--border-hairline)",
                    color: active ? "#ffffff" : "var(--text-secondary)",
                  }}
                >
                  <span style={{ color: active ? "#a5b4fc" : "var(--text-muted)", flexShrink: 0 }}>
                    {act.icon}
                  </span>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: 13.5, fontWeight: 600, color: active ? "#ffffff" : "var(--text-primary)" }}>
                      {act.title}
                    </div>
                    <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 1 }}>
                      {act.desc}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>

          <div
            style={{
              marginTop: "auto",
              padding: "12px 14px",
              borderRadius: "var(--radius-md)",
              background: "rgba(255, 255, 255, 0.025)",
              border: "1px solid var(--border-hairline)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
            }}
          >
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 12.5, fontWeight: 600, color: "var(--text-primary)" }}>
                Device ID
              </div>
              <div className="mono truncate" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                {identity.hasIdentity && identity.nodeId
                  ? `${identity.nodeId.slice(0, 16)}…`
                  : "Not configured"}
              </div>
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              <button type="button" className="btn btn-secondary btn-sm" onClick={onOpenIdentitySettings}>
                Identity
              </button>
              <button type="button" className="btn btn-secondary btn-sm" onClick={onOpenSettings} title="Settings (⌘,)">
                ⚙
              </button>
            </div>
          </div>
        </aside>

        {/* Right Workspace Launcher Form */}
        <form
          onSubmit={handleSubmit}
          style={{
            padding: 28,
            display: "flex",
            flexDirection: "column",
            gap: 18,
            overflowY: "auto",
          }}
        >
          <div>
            <h2 className="view-title" style={{ fontSize: 18 }}>
              {mode === "open"
                ? "Open a Repository"
                : mode === "init"
                  ? "Create a New Repository"
                  : "Join a Shared Repository"}
            </h2>
            <p className="card-subtitle" style={{ marginTop: 4 }}>
              {mode === "open"
                ? "Pick a project below or browse to a repository folder on your Mac."
                : mode === "init"
                  ? "Choose a folder to initialize a new encrypted Alpha repository."
                  : "Paste your teammate's invite ticket and pick a destination folder."}
            </p>
          </div>

          {mode === "open" && cleanProjects.length > 0 && (
            <div className="field" style={{ flex: 1, minHeight: 0 }}>
              <span className="field-label">Your Projects</span>
              <div className="list-stack" style={{ maxHeight: 240, overflowY: "auto" }}>
                {cleanProjects.map((p) => {
                  const selected = path === p.localPath;
                  return (
                    <div
                      key={p.projectIdHex}
                      className="list-row"
                      style={{
                        padding: 0,
                        gap: 4,
                        borderColor: selected ? "rgba(129, 140, 248, 0.55)" : undefined,
                        background: selected ? "rgba(99, 102, 241, 0.08)" : undefined,
                      }}
                    >
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => setPath(p.localPath)}
                        title={p.localPath}
                        style={{
                          flex: 1,
                          minWidth: 0,
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 10,
                          padding: "10px 12px",
                          background: "transparent",
                          border: "none",
                          color: "inherit",
                          textAlign: "left",
                          cursor: "pointer",
                        }}
                      >
                        <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-start", minWidth: 0 }}>
                          <span style={{ fontSize: 13.5, fontWeight: 600 }}>{p.name}</span>
                          <span className="mono truncate" style={{ fontSize: 12, color: "var(--text-muted)", maxWidth: "100%" }}>
                            {p.localPath} · {p.branches.join(", ")}
                          </span>
                        </div>
                        <span className="shrink-0 pill pill-emerald" style={{ fontSize: 11.5 }}>
                          {p.role}
                        </span>
                      </button>
                      {onRemoveProject && (
                        <button
                          type="button"
                          className="btn-ghost shrink-0"
                          disabled={busy}
                          aria-label={`Remove ${p.name} from projects`}
                          title="Delete repo from project list…"
                          onClick={() => {
                            setDeleteVaultOnRemove(false);
                            setRemoveTarget({ path: p.localPath, name: p.name });
                          }}
                          style={{
                            marginRight: 8,
                            padding: "4px 8px",
                            fontSize: 12,
                            color: "var(--text-muted)",
                          }}
                        >
                          ✕
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {mode === "open" && cleanProjects.length === 0 && recentPaths.length > 0 && (
            <div className="field">
              <span className="field-label">Recent Repositories</span>
              <div className="list-stack">
                {recentPaths.slice(0, 4).map((rp) => {
                  const baseName = rp.split(/[/\\]/).filter(Boolean).pop() ?? rp;
                  return (
                    <div
                      key={rp}
                      className="list-row"
                      style={{
                        padding: 0,
                        gap: 4,
                        borderColor: path === rp ? "var(--ring-active)" : undefined,
                      }}
                    >
                      <button
                        type="button"
                        onClick={() => setPath(rp)}
                        title={rp}
                        style={{
                          flex: 1,
                          minWidth: 0,
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 10,
                          padding: "10px 12px",
                          background: "transparent",
                          border: "none",
                          color: "inherit",
                          cursor: "pointer",
                        }}
                      >
                        <span className="mono truncate" style={{ fontSize: 12.5 }}>
                          {rp}
                        </span>
                        <span className="shrink-0" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                          Select
                        </span>
                      </button>
                      {onRemoveProject && (
                        <button
                          type="button"
                          className="btn-ghost shrink-0"
                          disabled={busy}
                          aria-label={`Remove ${baseName} from projects`}
                          title="Delete repo from recent list…"
                          onClick={() => {
                            setDeleteVaultOnRemove(false);
                            setRemoveTarget({ path: rp, name: baseName });
                          }}
                          style={{
                            marginRight: 8,
                            padding: "4px 8px",
                            fontSize: 12,
                            color: "var(--text-muted)",
                          }}
                        >
                          ✕
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {mode === "join" && (
            <>
              {!identity.hasIdentity && (
                <div className="list-row" style={{ flexDirection: "column", alignItems: "stretch", gap: 8 }}>
                  <div style={{ fontSize: 13, fontWeight: 500, color: "var(--amber-text)" }}>
                    Device ID required to join shared repositories
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={busy}
                      onClick={() => void onCreateIdentity()}
                    >
                      Create Device ID
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() => setShowImport((v) => !v)}
                    >
                      Import Key
                    </button>
                  </div>
                  {showImport && (
                    <div style={{ display: "flex", gap: 8 }}>
                      <input
                        className="input mono"
                        autoCorrect="off"
                        autoCapitalize="off"
                        autoComplete="off"
                        spellCheck={false}
                        placeholder="64-char hex recovery key"
                        value={importKey}
                        onChange={(e) => setImportKey(e.target.value)}
                      />
                      <button
                        type="button"
                        className="btn btn-secondary shrink-0"
                        disabled={busy || !importKey.trim()}
                        onClick={() => void onCreateIdentity(importKey.trim())}
                      >
                        Save
                      </button>
                    </div>
                  )}
                </div>
              )}

              <div className="field">
                <label className="field-label" htmlFor="invite-ticket">
                  Invite Ticket or Device ID
                </label>
                <textarea
                  id="invite-ticket"
                  className="textarea mono"
                  autoCorrect="off"
                  autoCapitalize="off"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="Paste invite ticket…"
                  value={ticket}
                  onChange={(e) => setTicket(e.target.value)}
                  required
                />
              </div>
            </>
          )}

          <div className="field" style={{ marginTop: "auto" }}>
            <label className="field-label" htmlFor="repo-path">
              {mode === "join" ? "Destination Folder" : "Repository Folder"}
            </label>
            <div style={{ display: "flex", gap: 8 }}>
              <input
                id="repo-path"
                className="input mono truncate"
                autoCorrect="off"
                autoCapitalize="off"
                autoComplete="off"
                spellCheck={false}
                placeholder="/Users/you/Projects/my-repo"
                value={path}
                title={path}
                onChange={(e) => setPath(e.target.value)}
                required
              />
              <button
                type="button"
                className="btn btn-secondary shrink-0"
                onClick={() => void browseFolder()}
              >
                Browse
              </button>
            </div>
          </div>

          {mode === "open" && isIdentityWrapped ? (
            <div
              style={{
                fontSize: 13,
                padding: "10px 12px",
                borderRadius: "var(--radius-md)",
                background: "var(--emerald-bg)",
                border: "1px solid var(--emerald-border)",
                color: "var(--emerald-text)",
              }}
            >
              Secured with your Mac Keychain — opens automatically without a passphrase.
            </div>
          ) : (
            <div className="field">
              <label className="field-label" htmlFor="vault-passphrase">
                {mode === "init" && identity.hasIdentity
                  ? "Passphrase (Optional)"
                  : "Passphrase"}
              </label>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  id="vault-passphrase"
                  type={showPw ? "text" : "password"}
                  className="input"
                  autoCorrect="off"
                  autoCapitalize="off"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={
                    mode === "init" && identity.hasIdentity
                      ? "Leave blank to unlock automatically with Device ID"
                      : "Enter repository passphrase"
                  }
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  required={
                    mode === "join" ||
                    (mode === "init" && !identity.hasIdentity) ||
                    (mode === "open" && !isIdentityWrapped)
                  }
                />
                <button
                  type="button"
                  className="btn btn-secondary shrink-0"
                  onClick={() => setShowPw((v) => !v)}
                  aria-label={showPw ? "Hide passphrase" : "Show passphrase"}
                >
                  {showPw ? "Hide" : "Show"}
                </button>
              </div>
            </div>
          )}

          {mode === "init" && (
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
              <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer", fontSize: 13, color: "var(--text-secondary)" }}>
                <input
                  type="checkbox"
                  checked={acceptSingleCopy}
                  onChange={(e) => setAcceptSingleCopy(e.target.checked)}
                />
                Allow local single-copy mode
              </label>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 12.5, color: "var(--text-muted)" }}>Min replicas</span>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setRMin((n) => Math.max(1, n - 1))}
                >
                  −
                </button>
                <span className="mono" style={{ minWidth: 16, textAlign: "center" }}>
                  {rMin}
                </span>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setRMin((n) => Math.min(5, n + 1))}
                >
                  +
                </button>
              </div>
            </div>
          )}

          <button
            type="submit"
            className="btn btn-primary btn-lg"
            disabled={busy || (mode === "join" && !identity.hasIdentity)}
          >
            {busy
              ? "Opening…"
              : mode === "open"
                ? "Open Repository"
                : mode === "init"
                  ? "Create & Open Repository"
                  : "Join & Clone Repository"}
          </button>
        </form>
      </div>

      {removeTarget && onRemoveProject && (
        <div
          className="modal-backdrop"
          style={{ paddingTop: 0, alignItems: "center" }}
          onClick={() => setRemoveTarget(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label={`Remove ${removeTarget.name}`}
            onClick={(e) => e.stopPropagation()}
            style={{
              width: "min(440px, 92vw)",
              background: "var(--bg-elevated)",
              border: "1px solid var(--border-strong)",
              borderRadius: "var(--radius-lg)",
              padding: 20,
              display: "flex",
              flexDirection: "column",
              gap: 14,
            }}
          >
            <div>
              <h3 className="card-title" style={{ margin: 0 }}>
                Delete repo from projects?
              </h3>
              <p className="card-subtitle" style={{ marginTop: 6 }}>
                Removes <span className="mono">{removeTarget.name}</span> from your Alpha project index and recent list.
              </p>
            </div>
            <label
              style={{
                display: "flex",
                alignItems: "flex-start",
                gap: 8,
                cursor: "pointer",
                fontSize: 12.5,
                color: "var(--text-secondary)",
                lineHeight: 1.4,
              }}
            >
              <input
                type="checkbox"
                checked={deleteVaultOnRemove}
                onChange={(e) => setDeleteVaultOnRemove(e.target.checked)}
                style={{ marginTop: 2 }}
              />
              <span>
                Also delete local <span className="mono">.alpha</span> vault &amp; keys from disk (keeps your source files)
              </span>
            </label>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setRemoveTarget(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                autoFocus
                className="btn btn-destructive"
                disabled={busy}
                onClick={async () => {
                  const target = removeTarget;
                  const del = deleteVaultOnRemove;
                  setRemoveTarget(null);
                  await onRemoveProject(target.path, target.name, del);
                  if (path === target.path) setPath("");
                }}
              >
                Remove Repository
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
