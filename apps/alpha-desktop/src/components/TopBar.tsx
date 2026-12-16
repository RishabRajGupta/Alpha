import type { RepoStatus } from "../types/alpha";

interface Props {
  status: RepoStatus;
  onAddReplica: () => void;
  onOpenPalette: () => void;
}

export function TopBar({ status, onAddReplica, onOpenPalette }: Props) {
  const isHealthy = status.durability.state === "Healthy";
  const isAmber = status.durability.state === "SingleCopyAmber";
  const pillClass = isHealthy ? "pill-emerald" : isAmber ? "pill-amber" : "pill-rose";

  return (
    <header className="top-bar">
      <div className="breadcrumb">
        <span style={{ fontWeight: 600 }}>{status.repoName}</span>
        <span className="breadcrumb-muted">/</span>
        <span className="mono" style={{ color: "var(--text-secondary)" }}>
          {status.activeBranch}
        </span>
        <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
          @{status.headShort}
        </span>
      </div>

      <div className="top-actions">
        <span className={`pill ${pillClass}`}>{status.durability.label}</span>
        {!isHealthy && (
          <button type="button" className="btn btn-secondary" onClick={onAddReplica} style={{ padding: "4px 10px" }}>
            Add Replica →
          </button>
        )}
        <button type="button" className="btn btn-secondary" onClick={onOpenPalette} style={{ padding: "4px 10px" }}>
          Commands <span className="kbd">⌘K</span>
        </button>
      </div>
    </header>
  );
}
