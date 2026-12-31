import { useState } from "react";

interface Props {
  open: boolean;
  busy: boolean;
  onImport: (url: string, gitRef?: string, asset?: string) => Promise<void>;
  onClose: () => void;
}

export function ImportFromGithubModal({ open, busy, onImport, onClose }: Props) {
  const [url, setUrl] = useState("");
  const [gitRef, setGitRef] = useState("");
  const [asset, setAsset] = useState("");

  if (!open) return null;

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim() || busy) return;
    await onImport(
      url.trim(),
      gitRef.trim() || undefined,
      asset.trim() || undefined
    );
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
        aria-label="Import Extension from GitHub"
        onClick={(e) => e.stopPropagation()}
        style={{
          width: "min(520px, 94vw)",
          background: "var(--bg-elevated)",
          border: "1px solid var(--border-strong)",
          borderRadius: "var(--radius-xl)",
          padding: 22,
          display: "flex",
          flexDirection: "column",
          gap: 14,
          boxShadow: "0 24px 64px rgba(0, 0, 0, 0.55)",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h2 className="card-title" style={{ margin: 0, fontSize: 16 }}>
              Import from GitHub
            </h2>
            <p className="card-subtitle" style={{ marginTop: 2 }}>
              Public github.com repo, release, tag, branch, or commit URL (HTTPS only)
            </p>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        <form onSubmit={(e) => void submit(e)} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div className="field">
            <label className="field-label" htmlFor="gh-ext-url">
              GitHub URL
            </label>
            <input
              id="gh-ext-url"
              className="input mono"
              autoCorrect="off"
              autoCapitalize="off"
              autoComplete="off"
              spellCheck={false}
              placeholder="https://github.com/owner/alpha-theme"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              required
            />
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
            <div className="field">
              <label className="field-label" htmlFor="gh-ext-ref">
                Ref / Branch / Tag (optional)
              </label>
              <input
                id="gh-ext-ref"
                className="input mono"
                autoCorrect="off"
                autoCapitalize="off"
                autoComplete="off"
                spellCheck={false}
                placeholder="main or v1.0.0"
                value={gitRef}
                onChange={(e) => setGitRef(e.target.value)}
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="gh-ext-asset">
                Release Asset (optional)
              </label>
              <input
                id="gh-ext-asset"
                className="input mono"
                autoCorrect="off"
                autoCapitalize="off"
                autoComplete="off"
                spellCheck={false}
                placeholder="theme.vsix"
                value={asset}
                onChange={(e) => setAsset(e.target.value)}
              />
            </div>
          </div>

          <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy || !url.trim()}>
              {busy ? "Fetching & Staging…" : "Inspect Package"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
