import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useRef, useState } from "react";
import { alphaApi, normalizeError } from "../api/tauri";
import type {
  RunnerExitEvent,
  RunnerOutputEvent,
  RunnerPreset,
  RunnerPresetId,
} from "../types/alpha";
import { Button } from "./ui";

const FALLBACK_PRESETS: RunnerPreset[] = [
  {
    id: "rust-test",
    label: "Cargo Test",
    program: "cargo",
    requiresFile: false,
    description: "Run `cargo test` in repository root",
  },
  {
    id: "rust-run",
    label: "Cargo Run",
    program: "cargo",
    requiresFile: false,
    description: "Run `cargo run` in repository root",
  },
  {
    id: "node",
    label: "Node.js File",
    program: "node",
    requiresFile: true,
    description: "Execute active script with `node`",
  },
  {
    id: "python",
    label: "Python 3 File",
    program: "python3",
    requiresFile: true,
    description: "Execute active `.py` file with `python3`",
  },
];

function inferPresetFromPath(relPath: string | null): RunnerPresetId {
  const ext = relPath?.split(".").pop()?.toLowerCase() ?? "";
  if (ext === "py") return "python";
  if (ext === "js" || ext === "mjs" || ext === "cjs") return "node";
  return "rust-test";
}

function stripAnsiClient(s: string): string {
  // Strip any residual ESC CSI / OSC control sequences defensively.
  return s.replace(/\u001b\[[0-?]*[ -/]*[@-~]|\u001b\][^\u0007]*\u0007/g, "");
}

interface Props {
  open: boolean;
  editingPath: string | null;
  runNonce: number;
  onClose: () => void;
  onError?: (title: string, err: unknown) => void;
}

export function OutputPanel({
  open,
  editingPath,
  runNonce,
  onClose,
  onError,
}: Props) {
  const [presets, setPresets] = useState<RunnerPreset[]>(FALLBACK_PRESETS);
  const [presetId, setPresetId] = useState<RunnerPresetId>(() =>
    inferPresetFromPath(editingPath)
  );
  const [manualPreset, setManualPreset] = useState(false);
  const [logText, setLogText] = useState("");
  const [truncated, setTruncated] = useState(false);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [exitInfo, setExitInfo] = useState<RunnerExitEvent | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const activeRunIdRef = useRef<string | null>(null);
  const handledNonceRef = useRef<number>(runNonce);
  const logBoxRef = useRef<HTMLPreElement>(null);

  useEffect(() => {
    let cancelled = false;
    void alphaApi
      .runnerListPresets()
      .then((list) => {
        if (!cancelled && list.length > 0) setPresets(list);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!manualPreset) {
      setPresetId(inferPresetFromPath(editingPath));
    }
  }, [editingPath, manualPreset]);

  useEffect(() => {
    let unlistenOut: (() => void) | null = null;
    let unlistenExit: (() => void) | null = null;
    let disposed = false;

    void listen<RunnerOutputEvent>("alpha://runner-output", (ev) => {
      if (disposed) return;
      if (ev.payload.runId !== activeRunIdRef.current) return;
      const chunk = stripAnsiClient(ev.payload.text);
      setLogText((prev) => {
        const combined = prev + chunk;
        return combined.length > 262144 ? combined.slice(-262144) : combined;
      });
      if (ev.payload.truncated) setTruncated(true);
    }).then((fn) => {
      if (disposed) fn();
      else unlistenOut = fn;
    });

    void listen<RunnerExitEvent>("alpha://runner-exit", (ev) => {
      if (disposed) return;
      if (ev.payload.runId !== activeRunIdRef.current) return;
      setRunningId(null);
      setExitInfo(ev.payload);
      if (ev.payload.truncated) setTruncated(true);
    }).then((fn) => {
      if (disposed) fn();
      else unlistenExit = fn;
    });

    return () => {
      disposed = true;
      unlistenOut?.();
      unlistenExit?.();
    };
  }, []);

  useEffect(() => {
    if (logBoxRef.current) {
      logBoxRef.current.scrollTop = logBoxRef.current.scrollHeight;
    }
  }, [logText]);

  const activePreset = presets.find((p) => p.id === presetId) ?? presets[0];

  const handleRun = useCallback(async () => {
    if (runningId) return;
    if (activePreset?.requiresFile && !editingPath) {
      setRunError("Select a target script file in the editor before running this preset.");
      return;
    }
    setLogText("");
    setTruncated(false);
    setExitInfo(null);
    setRunError(null);
    try {
      const res = await alphaApi.runnerStart(
        presetId,
        activePreset?.requiresFile ? editingPath ?? undefined : undefined
      );
      activeRunIdRef.current = res.runId;
      setRunningId(res.runId);
    } catch (err) {
      const apiErr = normalizeError(err);
      setRunError(apiErr.message);
      onError?.("Code Runner failed", err);
    }
  }, [runningId, activePreset, editingPath, presetId, onError]);

  useEffect(() => {
    if (runNonce > 0 && runNonce !== handledNonceRef.current) {
      handledNonceRef.current = runNonce;
      void handleRun();
    }
  }, [runNonce, handleRun]);

  const handleCancel = async () => {
    if (!runningId) return;
    try {
      await alphaApi.runnerCancel(runningId);
    } catch (err) {
      setRunError(normalizeError(err).message);
    }
  };

  if (!open) return null;

  const statusPill = runningId ? (
    <span className="pill pill-indigo mono" style={{ fontSize: 11 }}>
      Running…
    </span>
  ) : exitInfo ? (
    <span
      className={`pill mono ${exitInfo.status === "completed" ? "pill-emerald" : exitInfo.status === "timed_out" || exitInfo.status === "cancelled" ? "pill-amber" : "pill-rose"}`}
      style={{ fontSize: 11 }}
    >
      {exitInfo.status === "completed"
        ? `Exit 0 · ${exitInfo.elapsedMs}ms`
        : exitInfo.status === "timed_out"
          ? `Timed out · ${exitInfo.elapsedMs}ms`
          : exitInfo.status === "cancelled"
            ? `Cancelled · ${exitInfo.elapsedMs}ms`
            : `Exit ${exitInfo.exitCode ?? 1} · ${exitInfo.elapsedMs}ms`}
    </span>
  ) : null;

  return (
    <section
      aria-label="Code Runner Output"
      style={{
        height: 210,
        minHeight: 150,
        flexShrink: 0,
        display: "flex",
        flexDirection: "column",
        borderTop: "1px solid var(--border-strong)",
        background: "var(--bg-chrome-solid)",
      }}
    >
      <div
        style={{
          height: 36,
          padding: "0 12px",
          borderBottom: "1px solid var(--border-hairline)",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
          userSelect: "none",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
          <span style={{ fontSize: 12, fontWeight: 600, color: "var(--text-primary)" }}>
            Output
          </span>
          <select
            aria-label="Runner preset"
            className="branch-select"
            value={presetId}
            disabled={runningId !== null}
            onChange={(e) => {
              setManualPreset(true);
              setPresetId(e.target.value as RunnerPresetId);
            }}
            style={{ height: 24, fontSize: 12, padding: "0 8px" }}
          >
            {presets.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </select>
          {statusPill}
          {truncated && (
            <span className="pill pill-amber mono" style={{ fontSize: 10.5 }}>
              256 KB cap reached
            </span>
          )}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <Button
            size="sm"
            variant="primary"
            disabled={runningId !== null || Boolean(activePreset?.requiresFile && !editingPath)}
            onClick={() => void handleRun()}
            tooltip="Run selected preset (⌘⇧R)"
          >
            Run
          </Button>
          <Button
            size="sm"
            variant="destructive"
            disabled={runningId === null}
            onClick={() => void handleCancel()}
            tooltip="Stop running process tree"
          >
            Cancel
          </Button>
          <Button
            size="sm"
            variant="ghost"
            disabled={!logText}
            onClick={() => void navigator.clipboard?.writeText(logText)}
            tooltip="Copy output"
          >
            Copy
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              setLogText("");
              setExitInfo(null);
              setRunError(null);
              setTruncated(false);
            }}
            tooltip="Clear output"
          >
            Clear
          </Button>
          <Button size="sm" variant="ghost" onClick={onClose} aria-label="Close Output Panel">
            ×
          </Button>
        </div>
      </div>

      {runError && (
        <div
          role="alert"
          style={{
            padding: "6px 12px",
            fontSize: 12,
            background: "var(--rose-bg)",
            color: "var(--rose-text)",
            borderBottom: "1px solid var(--rose-border)",
          }}
        >
          {runError}
        </div>
      )}

      <pre
        ref={logBoxRef}
        className="mono"
        style={{
          flex: 1,
          minHeight: 0,
          margin: 0,
          padding: "10px 12px",
          overflow: "auto",
          fontSize: 12,
          lineHeight: 1.5,
          color: "var(--text-primary)",
          background: "var(--bg-canvas)",
          whiteSpace: "pre-wrap",
          wordBreak: "break-word",
        }}
      >
        {logText ||
          (runningId
            ? "Waiting for process output…"
            : "Click Run or press ⌘⇧R to execute the selected preset.")}
      </pre>
    </section>
  );
}
