import { useEffect, useRef, useState } from "react";
import { alphaApi } from "../api/tauri";
import type { RepoStatus, SnapshotInspect, SnapshotItem } from "../types/alpha";

interface Props {
  status: RepoStatus;
  snapshots: SnapshotItem[];
  busy: boolean;
  onCommitSnapshot: (message: string) => Promise<void>;
  onRefresh: () => void;
  onCopy: (text: string, label: string) => void;
}

const SPLIT_STORAGE_KEY = "alpha.workspaceSplitPct";

function loadSplitPct(): number {
  try {
    const raw = localStorage.getItem(SPLIT_STORAGE_KEY);
    if (raw) {
      const n = Number(raw);
      if (Number.isFinite(n)) return Math.max(25, Math.min(75, n));
    }
  } catch {
    // ignore storage errors
  }
  return 42;
}

function formatRelativeTime(tsMs: number): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - tsMs) / 1000));
  if (diffSec < 45) return "just now";
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export function WorkspaceView({
  status,
  snapshots,
  busy,
  onCommitSnapshot,
  onRefresh,
  onCopy,
}: Props) {
  const [message, setMessage] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [inspect, setInspect] = useState<SnapshotInspect | null>(null);
  const [inspectLoading, setInspectLoading] = useState(false);
  const [expandedDiff, setExpandedDiff] = useState<Record<string, boolean>>({});
  const [splitPct, setSplitPct] = useState<number>(loadSplitPct);
  const [dragging, setDragging] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!dragging) return;
    const onMove = (e: MouseEvent) => {
      const el = containerRef.current;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      if (rect.width <= 0) return;
      const pct = ((e.clientX - rect.left) / rect.width) * 100;
      const clamped = Math.max(25, Math.min(75, Math.round(pct * 10) / 10));
      setSplitPct(clamped);
    };
    const onUp = () => {
      setDragging(false);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [dragging]);

  useEffect(() => {
    try {
      localStorage.setItem(SPLIT_STORAGE_KEY, String(splitPct));
    } catch {
      // ignore storage errors
    }
  }, [splitPct]);

  const submit = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!message.trim() || busy) return;
    await onCommitSnapshot(message.trim());
    setMessage("");
  };

  const handleCopySnap = (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    onCopy(id, "Snapshot ID");
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
  };

  const handleSelectSnap = async (id: string) => {
    if (selectedId === id) {
      setSelectedId(null);
      setInspect(null);
      return;
    }
    setSelectedId(id);
    setInspectLoading(true);
    try {
      const details = await alphaApi.repoSnapshotInspect(id);
      setInspect(details);
    } catch {
      setInspect(null);
    } finally {
      setInspectLoading(false);
    }
  };

  return (
    <div
      ref={containerRef}
      className="split-panes"
      style={{ userSelect: dragging ? "none" : undefined }}
    >
      <section className="split-pane split-pane-left" style={{ width: `${splitPct}%`, minWidth: 280 }}>
        <div className="pane-header">
          <div className="truncate" style={{ minWidth: 0 }}>
            <h2 className="card-title">Working Tree Changes</h2>
            <p className="card-subtitle truncate">
              {status.changes.length === 0
                ? "Clean tree"
                : `${status.changes.length} modified file${status.changes.length === 1 ? "" : "s"}`}
            </p>
          </div>
          <button
            type="button"
            className="btn btn-secondary shrink-0"
            onClick={onRefresh}
            style={{ padding: "4px 10px", fontSize: 12 }}
          >
            Refresh
          </button>
        </div>

        <div className="pane-body">
          {status.changes.length === 0 ? (
            <div
              style={{
                height: "100%",
                minHeight: 160,
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                gap: 6,
                color: "var(--text-muted)",
                fontSize: 12,
                textAlign: "center",
                padding: 20,
              }}
            >
              <svg
                width="26"
                height="26"
                viewBox="0 0 24 24"
                fill="none"
                stroke="rgba(16, 185, 129, 0.7)"
                strokeWidth="1.6"
                strokeLinecap="round"
                strokeLinejoin="round"
                style={{ marginBottom: 2 }}
              >
                <path d="M20 6 9 17l-5-5" />
              </svg>
              <span style={{ color: "var(--text-secondary)", fontWeight: 500 }}>
                Working tree is clean
              </span>
              <span>
                Edit files in <span className="mono">{status.repoName}</span> and click Refresh.
              </span>
            </div>
          ) : (
            status.changes.map((c) => (
              <div key={c.path} className="compact-row" style={{ minWidth: 0 }}>
                <span className="mono truncate" style={{ fontSize: 12, minWidth: 0 }} title={c.path}>
                  {c.path}
                </span>
                <span className={`badge-status badge-${c.status} shrink-0`}>{c.status}</span>
              </div>
            ))
          )}
        </div>

        <form onSubmit={submit} className="pane-footer field">
          <label className="field-label" htmlFor="snapshot-msg">
            Snapshot Message
          </label>
          <textarea
            id="snapshot-msg"
            className="textarea"
            style={{ minHeight: 68 }}
            placeholder="Describe what this encrypted snapshot seals..."
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                e.preventDefault();
                void submit();
              }
            }}
          />
          <button
            type="submit"
            className="btn btn-primary"
            disabled={busy || !message.trim()}
            style={{ whiteSpace: "nowrap" }}
          >
            {busy ? "Committing…" : "Commit Encrypted Snapshot"}
            <span className="kbd" style={{ color: "rgba(224, 231, 255, 0.72)", width: "auto", marginLeft: 8 }}>
              ⌘⏎
            </span>
          </button>
        </form>
      </section>

      <div
        role="separator"
        aria-orientation="vertical"
        className={`split-resizer ${dragging ? "dragging" : ""}`}
        onMouseDown={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        title="Drag to resize panes"
      />

      <section className="split-pane" style={{ flex: 1, minWidth: 320 }}>
        <div className="pane-header">
          <div className="truncate" style={{ minWidth: 0 }}>
            <h2 className="card-title">Encrypted Snapshot History</h2>
            <p className="card-subtitle truncate">
              Merkle-DAG on <span className="mono">{status.activeBranch}</span>
            </p>
          </div>
          <span className="mono shrink-0" style={{ fontSize: 11, color: "var(--text-muted)" }}>
            {snapshots.length} commit(s)
          </span>
        </div>

        <div className="pane-body">
          {snapshots.length === 0 ? (
            <div
              style={{
                height: "100%",
                minHeight: 160,
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                gap: 6,
                color: "var(--text-muted)",
                fontSize: 12,
                padding: 20,
              }}
            >
              <span className="pill pill-amber">No Commits</span>
              <span>Seal your first encrypted snapshot on the left.</span>
            </div>
          ) : (
            <div className="timeline-list">
              {snapshots.map((snap, idx) => (
                <div
                  key={snap.id}
                  className={`commit-row ${selectedId === snap.id ? "selected" : ""}`}
                  onClick={() => void handleSelectSnap(snap.id)}
                >
                  <span
                    className="timeline-dot"
                    style={{
                      background: idx === 0 ? "var(--accent)" : "rgba(255,255,255,0.24)",
                      boxShadow: idx === 0 ? "0 0 8px rgba(99,102,241,0.65)" : undefined,
                    }}
                  />
                  <div style={{ minWidth: 0, flex: 1, display: "flex", flexDirection: "column", gap: 3 }}>
                    <div
                      className="truncate"
                      style={{ fontSize: 13, fontWeight: 600, color: "var(--text-primary)" }}
                      title={snap.message}
                    >
                      {snap.message}
                    </div>
                    <div
                      className="mono truncate"
                      style={{
                        fontSize: 11,
                        color: "var(--text-muted)",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {snap.authorShort} · {formatRelativeTime(snap.timestampMs)}
                      {snap.parents.length > 0 ? ` · parent ${snap.parents[0]}` : ""}
                    </div>
                  </div>

                  <button
                    type="button"
                    className="btn btn-secondary shrink-0 mono"
                    style={{
                      padding: "2px 8px",
                      fontSize: 11,
                      color: copiedId === snap.id ? "var(--emerald)" : "var(--text-secondary)",
                    }}
                    onClick={(e) => handleCopySnap(snap.id, e)}
                    title={`Copy full OID: ${snap.id}`}
                  >
                    {copiedId === snap.id ? "Copied" : snap.shortId}
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {selectedId && (
          <div
            className="pane-footer"
            style={{
              maxHeight: 260,
              overflowY: "auto",
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <span className="field-label">Snapshot Inspector</span>
              <button
                type="button"
                className="btn-ghost"
                style={{ fontSize: 11, padding: "2px 6px", borderRadius: 4 }}
                onClick={() => {
                  setSelectedId(null);
                  setInspect(null);
                }}
              >
                Close
              </button>
            </div>
            {inspectLoading ? (
              <div className="muted" style={{ fontSize: 12 }}>
                Decrypting snapshot tree…
              </div>
            ) : inspect ? (
              <>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                  {inspect.fileCount} file(s) · {formatBytes(inspect.totalBytes)} ·{" "}
                  {inspect.changedFiles.length} change(s)
                </div>
                {inspect.changedFiles.length === 0 ? (
                  <div className="muted" style={{ fontSize: 12 }}>
                    No file differences vs parent.
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    {inspect.changedFiles.map((f) => {
                      const open = !!expandedDiff[f.path];
                      return (
                        <div
                          key={f.path}
                          style={{
                            border: "1px solid var(--border-hairline)",
                            borderRadius: "var(--radius-sm)",
                            background: "var(--bg-input)",
                            padding: "5px 8px",
                          }}
                        >
                          <div
                            style={{
                              display: "grid",
                              gridTemplateColumns: "1fr auto auto",
                              alignItems: "center",
                              gap: 12,
                              cursor: f.diffPreview ? "pointer" : "default",
                            }}
                            onClick={() => {
                              if (f.diffPreview) {
                                setExpandedDiff((p) => ({ ...p, [f.path]: !p[f.path] }));
                              }
                            }}
                          >
                            <span className="mono truncate" style={{ fontSize: 11, minWidth: 0 }} title={f.path}>
                              {f.path}
                            </span>
                            <span className="mono muted" style={{ fontSize: 10, whiteSpace: "nowrap" }}>
                              {formatBytes(f.oldSize)} → {formatBytes(f.newSize)}
                            </span>
                            <span className={`badge-status badge-${f.status}`}>{f.status}</span>
                          </div>
                          {open && f.diffPreview && (
                            <pre
                              className="mono"
                              style={{
                                margin: "6px 0 0",
                                padding: 8,
                                background: "rgba(0,0,0,0.35)",
                                borderRadius: 4,
                                fontSize: 10.5,
                                overflowX: "auto",
                                maxHeight: 140,
                                whiteSpace: "pre-wrap",
                                color: "var(--text-secondary)",
                              }}
                            >
                              {f.diffPreview}
                            </pre>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </>
            ) : (
              <div className="muted" style={{ fontSize: 12 }}>
                Unable to inspect snapshot.
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
