import { useState } from "react";

interface Props {
  recentPaths: string[];
  busy: boolean;
  onUnlock: (path: string, passphrase: string) => Promise<void>;
  onInit: (
    path: string,
    passphrase: string,
    rMin: number,
    acceptSingleCopy: boolean
  ) => Promise<void>;
}

export function UnlockScreen({ recentPaths, busy, onUnlock, onInit }: Props) {
  const [mode, setMode] = useState<"open" | "init">(recentPaths.length > 0 ? "open" : "init");
  const [path, setPath] = useState(recentPaths[0] ?? "");
  const [passphrase, setPassphrase] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [rMin, setRMin] = useState(2);
  const [acceptSingleCopy, setAcceptSingleCopy] = useState(true);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!path.trim() || !passphrase) return;
    if (mode === "open") {
      await onUnlock(path.trim(), passphrase);
    } else {
      await onInit(path.trim(), passphrase, rMin, acceptSingleCopy);
    }
    setPassphrase("");
  };

  return (
    <div className="unlock-wrap">
      <form className="unlock-card" onSubmit={handleSubmit}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <div>
            <h1 style={{ margin: 0, fontSize: 18, fontWeight: 600, letterSpacing: "-0.02em" }}>
              Alpha Vault
            </h1>
            <p className="card-subtitle" style={{ marginTop: 4 }}>
              Zero-knowledge encrypted version control
            </p>
          </div>
          <span className="pill pill-emerald mono">v1.0.0</span>
        </div>

        <div className="segmented">
          <button
            type="button"
            className={mode === "open" ? "active" : ""}
            onClick={() => setMode("open")}
          >
            Open Existing .alpha Repo
          </button>
          <button
            type="button"
            className={mode === "init" ? "active" : ""}
            onClick={() => setMode("init")}
          >
            Initialize New Encrypted Repo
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
                  style={{
                    borderColor: path === rp ? "var(--ring-active)" : undefined,
                  }}
                >
                  <span className="mono" style={{ fontSize: 12, overflow: "hidden", textOverflow: "ellipsis" }}>
                    {rp}
                  </span>
                  <span style={{ fontSize: 11, color: "var(--text-muted)" }}>Select</span>
                </button>
              ))}
            </div>
          </div>
        )}

        <div className="field">
          <label className="field-label" htmlFor="repo-path">
            Repository Directory Path
          </label>
          <input
            id="repo-path"
            className="input mono"
            placeholder="/Users/you/Projects/my-encrypted-repo"
            value={path}
            onChange={(e) => setPath(e.target.value)}
            required
          />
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
              className="btn btn-secondary"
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
                  Required distinct failure-domain copies (ADR-0004)
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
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
              />
              <div>
                <div style={{ fontWeight: 500, fontSize: 12 }}>Accept Single-Copy Risk (ADR-0004)</div>
                <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                  Allows local initialization before adding remote storage replicas. Repository stays
                  in Amber advisory mode until {rMin} distinct replicas are verified.
                </div>
              </div>
            </label>
          </>
        )}

        <button type="submit" className="btn btn-primary" disabled={busy} style={{ padding: "10px 14px" }}>
          {busy
            ? "Unlocking Vault..."
            : mode === "open"
            ? "Unlock Encrypted Vault"
            : "Initialize & Unlock Vault"}
        </button>
      </form>
    </div>
  );
}
