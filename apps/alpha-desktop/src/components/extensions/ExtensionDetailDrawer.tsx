import type { ExtensionPreview, InstalledExtension } from "../../types/alpha";

interface PreviewProps {
  mode: "preview";
  preview: ExtensionPreview;
  busy: boolean;
  onConfirm: (token: string) => Promise<void>;
  onCancel: (token: string) => Promise<void>;
}

interface InstalledProps {
  mode: "installed";
  extension: InstalledExtension;
  onClose: () => void;
}

type Props = PreviewProps | InstalledProps;

export function ExtensionDetailDrawer(props: Props) {
  const isPreview = props.mode === "preview";
  const title = isPreview ? props.preview.displayName : props.extension.displayName;
  const id = isPreview ? props.preview.id : props.extension.id;
  const version = isPreview ? props.preview.version : props.extension.version;
  const source = isPreview ? props.preview.source : props.extension.source;
  const commitSha = isPreview ? props.preview.commitSha : props.extension.commitSha;
  const sha256 = isPreview ? props.preview.sha256Hex : props.extension.sha256Hex;
  const license = isPreview ? props.preview.license : props.extension.license;
  const description = isPreview ? props.preview.description : props.extension.description;
  const permissions = isPreview ? props.preview.permissions : props.extension.manifest.permissions;
  const warnings = isPreview ? props.preview.warnings : props.extension.manifest.warnings;
  const skipped = isPreview
    ? props.preview.skippedContributions
    : props.extension.manifest.skippedContributions;

  const checksumStatus = isPreview
    ? props.preview.checksumStatus
    : props.extension.checksumVerified
      ? "verified (integrity only; author identity not verified)"
      : "unverified (no published checksum)";

  const themesCount = isPreview ? props.preview.themesCount : props.extension.manifest.themes.length;
  const snippetsCount = isPreview
    ? props.preview.snippetsCount
    : props.extension.manifest.snippets.length;
  const commandsCount = isPreview
    ? props.preview.commandsCount
    : props.extension.manifest.commands.length;
  const keybindingsCount = isPreview
    ? props.preview.keybindingsCount
    : props.extension.manifest.keybindings.length;

  const handleClose = () => {
    if (isPreview) {
      void props.onCancel(props.preview.token);
    } else {
      props.onClose();
    }
  };

  return (
    <div
      className="modal-backdrop"
      style={{ paddingTop: 0, alignItems: "center", padding: 20 }}
      onClick={handleClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={isPreview ? "Preview Extension Install" : "Extension Details"}
        onClick={(e) => e.stopPropagation()}
        style={{
          width: "min(600px, 94vw)",
          maxHeight: "86vh",
          overflowY: "auto",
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
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}>
          <div style={{ minWidth: 0 }}>
            <h2 className="card-title" style={{ margin: 0, fontSize: 16 }}>
              {title}
            </h2>
            <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
              {id} · v{version} · {source}
            </div>
          </div>
          <button type="button" className="btn btn-secondary btn-sm shrink-0" onClick={handleClose}>
            {isPreview ? "Cancel" : "Close"}
          </button>
        </div>

        {description && (
          <p style={{ margin: 0, fontSize: 13, color: "var(--text-secondary)", lineHeight: 1.5 }}>
            {description}
          </p>
        )}

        <div className="list-stack">
          <div className="list-row">
            <span>License</span>
            <span className="mono">{license}</span>
          </div>
          {commitSha && (
            <div className="list-row">
              <span>Resolved Commit</span>
              <span className="mono">{commitSha.slice(0, 12)}</span>
            </div>
          )}
          <div className="list-row">
            <span>Archive SHA-256</span>
            <span className="mono" style={{ fontSize: 11.5 }} title={sha256}>
              {sha256.slice(0, 16)}…
            </span>
          </div>
          <div className="list-row">
            <span>Checksum Status</span>
            <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>{checksumStatus}</span>
          </div>
          <div className="list-row">
            <span>Requested Permissions</span>
            <span className="pill pill-emerald" style={{ fontSize: 11 }}>
              {permissions.length === 0 ? "None (declarative v1)" : permissions.join(", ")}
            </span>
          </div>
          <div className="list-row">
            <span>Contributions</span>
            <span className="mono" style={{ fontSize: 12 }}>
              {themesCount} theme(s) · {snippetsCount} snippet(s) · {commandsCount} cmd(s) · {keybindingsCount} key(s)
            </span>
          </div>
        </div>

        {warnings.length > 0 && (
          <div className="banner-amber" style={{ padding: "10px 12px", fontSize: 12.5, display: "flex", flexDirection: "column", gap: 4 }}>
            <strong>Warnings</strong>
            {warnings.map((w, i) => (
              <span key={i}>{w}</span>
            ))}
          </div>
        )}

        {skipped.length > 0 && (
          <div className="card" style={{ padding: "10px 12px", fontSize: 12.5 }}>
            <strong>Skipped (unsupported in declarative v1):</strong>{" "}
            <span className="mono">{skipped.join(", ")}</span>
          </div>
        )}

        <div style={{ fontSize: 11.5, color: "var(--text-muted)", lineHeight: 1.45 }}>
          Integrity notice: a matching SHA-256 checksum verifies archive integrity only; it does not prove the author&apos;s identity. Zero third-party code is executed.
        </div>

        {isPreview && (
          <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, paddingTop: 4 }}>
            <button
              type="button"
              className="btn btn-secondary"
              disabled={props.busy}
              onClick={() => void props.onCancel(props.preview.token)}
            >
              Cancel &amp; Discard
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={props.busy}
              onClick={() => void props.onConfirm(props.preview.token)}
            >
              {props.busy ? "Installing…" : "Confirm Install"}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
