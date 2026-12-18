import { open } from "@tauri-apps/plugin-dialog";
import { useState } from "react";
import type { IdentityStatus } from "../types/alpha";

interface Props {
  recentPaths: string[];
  identity: IdentityStatus;
  busy: boolean;
  onUnlock: (path: string, passphrase: string) => Promise<void>;
  onInit: (
    path: string,
    passphrase: string,
    rMin: number,
    acceptSingleCopy: boolean
  ) => Promise<void>;
  onJoin: (ticket: string, targetDir: string, passphrase: string) => Promise<void>;
  onCreateIdentity: (optionalKeyHex?: string) => Promise<void>;
}

export function UnlockScreen({
  recentPaths,
  identity,
  busy,
  onUnlock,
  onInit,
  onJoin,
  onCreateIdentity,
}: Props) {
  const [mode, setMode] = useState<"open" | "init" | "join">(recentPaths.length > 0 ? "open" : "init");
  const [path, setPath] = useState(recentPaths[0] ?? "");
  const [ticket, setTicket] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [rMin, setRMin] = useState(1);
  const [acceptSingleCopy, setAcceptSingleCopy] = useState(true);
  const [importKey, setImportKey] = useState("");
  const [showImport, setShowImport] = useState(false);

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
    if (!path.trim() || !passphrase) return;
    if (mode === "open") {
      await onUnlock(path.trim(), passphrase);
    } else if (mode === "init") {
      await onInit(path.trim(), passphrase, rMin, acceptSingleCopy);
    } else {
      if (!ticket.trim()) return;
      await onJoin(ticket.trim(), path.trim(), passphrase);
    }
    setPassphrase("");
  };

  return (
    <div className="unlock-wrap">
      <form className="unlock-card" onSubmit={handleSubmit}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
          <div className="truncate">
            <h1 style={{ margin: 0, fontSize: 18, fontWeight: 600, letterSpacing: "-0.02em" }}>
              Alpha Vault
            </h1>
            <p className="card-subtitle truncate" style={{ marginTop: 4 }}>
              Serverless peer-to-peer encrypted version control
            </p>
          </div>
          <span className="pill pill-emerald mono shrink-0">v1.0.0</span>
        </div>

        <div className="segmented" style={{ gridTemplateColumns: "1fr 1fr 1fr" }}>
          <button
            type="button"
            className={mode === "open" ? "active" : ""}
            onClick={() => setMode("open")}
          >
            Open Existing
          </button>
          <button
            type="button"
            className={mode === "init" ? "active" : ""}
            onClick={() => setMode("init")}
          >
            Initialize New
          </button>
          <button
            type="button"
            className={mode === "join" ? "active" : ""}
            onClick={() => setMode("join")}
          >
            Join Shared Repo
          </button>
        </div>

        {recentPaths.length > 0 && mode === "open" && (
          <div className="field">
            <span className="field-label">Recent Repositories</span>
            <div className="list-stack">
              {recentPaths.slice(0, 3).map((rp) => (
                <button
                  key={rp}
                  type="button"
                  className="list-row"
                  onClick={() => setPath(rp)}
                  title={rp}
                  style={{
                    borderColor: path === rp ? "var(--ring-active)" : undefined,
                  }}
                >
                  <span className="mono truncate" style={{ fontSize: 12 }}>
                    {rp}
                  </span>
                  <span className="shrink-0" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                    Select
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}

        {mode === "join" && (
          <>
            {!identity.hasIdentity && (
              <div className="list-row" style={{ flexDirection: "column", alignItems: "stretch", gap: 8 }}>
                <div style={{ fontSize: 12, fontWeight: 500, color: "var(--amber-text)" }}>
                  P2P Identity Required to Join Shared Repos
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy}
                    onClick={() => void onCreateIdentity()}
                  >
                    Create Node Identity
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
                Invite Node ID or Ticket
              </label>
              <textarea
                id="invite-ticket"
                className="textarea mono"
                placeholder="alpha-id:... or alpha-iroh-v1:..."
                value={ticket}
                onChange={(e) => setTicket(e.target.value)}
                required
              />
            </div>
          </>
        )}

        <div className="field">
          <label className="field-label" htmlFor="repo-path">
            {mode === "join" ? "Save Folder" : "Repository Directory Path"}
          </label>
          <div style={{ display: "flex", gap: 8 }}>
            <input
              id="repo-path"
              className="input mono truncate"
              placeholder="/Users/you/Projects/my-encrypted-repo"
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
              Browse…
            </button>
          </div>
        </div>

        <div className="field">
          <label className="field-label" htmlFor="vault-passphrase">
            Vault Passphrase
          </label>
          <div style={{ display: "flex", gap: 8 }}>
            <input
              id="vault-passphrase"
              type={showPw ? "text" : "password"}
              className="input"
              placeholder="Argon2id passphrase (held in memory only)"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              required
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

        {mode === "init" && (
          <>
            <div className="list-row" style={{ alignItems: "center" }}>
              <div>
                <div style={{ fontWeight: 500, fontSize: 12 }}>Minimum Replicas (r_min)</div>
                <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  Required distinct failure-domain copies (default 1 for local-first)
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }} className="shrink-0">
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setRMin((n) => Math.max(1, n - 1))}
                >
                  −
                </button>
                <span className="mono" style={{ minWidth: 18, textAlign: "center" }}>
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

            <label
              className="list-row"
              style={{ alignItems: "flex-start", cursor: "pointer", gap: 10 }}
            >
              <input
                type="checkbox"
                checked={acceptSingleCopy}
                onChange={(e) => setAcceptSingleCopy(e.target.checked)}
                style={{ marginTop: 3 }}
                className="shrink-0"
              />
              <div>
                <div style={{ fontWeight: 500, fontSize: 12 }}>Accept Single-Copy Risk (ADR-0004)</div>
                <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                  Allows local-first operation before adding peer or remote storage replicas.
                </div>
              </div>
            </label>
          </>
        )}

        <button
          type="submit"
          className="btn btn-primary"
          disabled={busy || (mode === "join" && !identity.hasIdentity)}
          style={{ padding: "10px 14px" }}
        >
          {busy
            ? "Working..."
            : mode === "open"
            ? "Unlock Encrypted Vault"
            : mode === "init"
            ? "Initialize & Unlock Vault"
            : "Join & Sync"}
        </button>
      </form>
    </div>
  );
}
