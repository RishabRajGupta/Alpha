import { useEffect, useState } from "react";
import { alphaApi, normalizeError } from "../api/tauri";
import type {
  IdentityRecordItem,
  IdentityReplaceReport,
  IdentityShow,
  MacAuthStatus,
} from "../types/alpha";

interface Props {
  open: boolean;
  identity: IdentityShow;
  onClose: () => void;
  onChanged: () => Promise<void>;
  onCopy: (text: string, label: string) => void;
}

export function IdentityModal({ open, identity, onClose, onChanged, onCopy }: Props) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [identities, setIdentities] = useState<IdentityRecordItem[]>([]);
  const [authStatus, setAuthStatus] = useState<MacAuthStatus | null>(null);
  const [newLabel, setNewLabel] = useState("");
  const [showNewForm, setShowNewForm] = useState(false);
  const [createdMnemonic, setCreatedMnemonic] = useState<string | null>(null);
  const [confirmReveal, setConfirmReveal] = useState(false);
  const [exportFormat, setExportFormat] = useState<"mnemonic" | "hex">("mnemonic");
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);
  const [revealSecondsLeft, setRevealSecondsLeft] = useState(0);
  const [replaceReport, setReplaceReport] = useState<IdentityReplaceReport | null>(null);
  const [retiredOld, setRetiredOld] = useState(false);
  const [importInput, setImportInput] = useState("");
  const [importLabel, setImportLabel] = useState("");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const loadList = async () => {
    try {
      const [res, mac] = await Promise.all([
        alphaApi.identityList(),
        alphaApi.macAuthStatus().catch(() => null),
      ]);
      setIdentities(res.identities);
      if (mac) setAuthStatus(mac);
    } catch {
      // ignore outside Tauri
    }
  };

  useEffect(() => {
    if (!open) return;
    void loadList();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  // Auto-hide revealed secret after 30s and clear clipboard if it still matches.
  useEffect(() => {
    if (!revealedSecret) {
      setRevealSecondsLeft(0);
      return;
    }
    setRevealSecondsLeft(30);
    const interval = window.setInterval(() => {
      setRevealSecondsLeft((prev) => {
        if (prev <= 1) {
          window.clearInterval(interval);
          const secretToClear = revealedSecret;
          setRevealedSecret(null);
          void alphaApi.clipboardClearIfMatches(secretToClear).catch(() => {});
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(interval);
  }, [revealedSecret]);

  if (!open) return null;

  const copyWithFeedback = (text: string, label: string, tag: string) => {
    onCopy(text, label);
    setCopiedKey(tag);
    setTimeout(() => setCopiedKey((prev) => (prev === tag ? null : prev)), 1500);
  };

  const handleInit = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await alphaApi.identityInit(newLabel.trim() || undefined);
      setCreatedMnemonic(res.mnemonic);
      setNewLabel("");
      setShowNewForm(false);
      await loadList();
      await onChanged();
    } catch (err) {
      setError(normalizeError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleSwitch = async (id: string) => {
    setBusy(true);
    setError(null);
    setRevealedSecret(null);
    setCreatedMnemonic(null);
    try {
      await alphaApi.identitySwitch(id);
      await loadList();
      await onChanged();
    } catch (err) {
      setError(normalizeError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleReveal = async (fmt: "mnemonic" | "hex" = exportFormat) => {
    if (!confirmReveal) return;
    setBusy(true);
    setError(null);
    try {
      const res = await alphaApi.identityExport(true, fmt, true);
      setRevealedSecret(res.mnemonic);
    } catch (err) {
      setError(normalizeError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleReplaceIdentity = async () => {
    setBusy(true);
    setError(null);
    setRetiredOld(false);
    try {
      const report = await alphaApi.identityReplace();
      setReplaceReport(report);
      await loadList();
      await onChanged();
    } catch (err) {
      setError(normalizeError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleRetireOld = async () => {
    if (!replaceReport) return;
    setBusy(true);
    setError(null);
    try {
      await alphaApi.identityRetire(replaceReport.oldId);
      setRetiredOld(true);
      await loadList();
    } catch (err) {
      setError(normalizeError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = importInput.trim().replace(/\s+/g, " ");
    if (!cleaned) return;
    setBusy(true);
    setError(null);
    try {
      await alphaApi.identityImport(cleaned, importLabel.trim() || undefined);
      setImportInput("");
      setImportLabel("");
      setCreatedMnemonic(null);
      setRevealedSecret(null);
      await loadList();
      await onChanged();
    } catch (err) {
      setError(normalizeError(err).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="modal-backdrop"
      style={{ paddingTop: 0, alignItems: "center", padding: 20 }}
      onClick={onClose}
    >
      <div
        className="palette-card"
        role="dialog"
        aria-modal="true"
        aria-label="Device Identities and Recovery"
        style={{
          width: "100%",
          maxWidth: 640,
          maxHeight: "88vh",
          overflowY: "auto",
          background: "#121318",
          padding: 24,
          display: "flex",
          flexDirection: "column",
          gap: 16,
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
          <div style={{ minWidth: 0 }}>
            <h2 className="card-title" style={{ margin: 0 }}>
              Device Identities &amp; Recovery
            </h2>
            <p className="card-subtitle" style={{ marginTop: 4 }}>
              Persistent Ed25519 Device IDs &amp; OS keychain storage
            </p>
          </div>
          <button type="button" className="btn btn-secondary shrink-0" onClick={onClose}>
            Close
          </button>
        </div>

        {authStatus && (
          <div
            style={{
              padding: "10px 12px",
              borderRadius: "var(--radius-md)",
              border: "1px solid var(--border-hairline)",
              background: "var(--bg-elevated)",
              display: "flex",
              flexDirection: "column",
              gap: 4,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <span style={{ fontSize: 12.5, fontWeight: 600 }}>Unlock &amp; Reveal Protection</span>
              <span className="pill pill-amber" style={{ fontSize: 11 }}>
                {authStatus.label}
              </span>
            </div>
            <span style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.45 }}>
              {authStatus.note}
            </span>
          </div>
        )}

        {error && (
          <div
            className="banner-rose mono"
            style={{ fontSize: 12, padding: 10, borderRadius: 8, wordBreak: "break-word" }}
          >
            {error}
          </div>
        )}

        {/* Identity Switcher */}
        <div className="field">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span className="field-label">Saved Identities ({identities.length})</span>
            <div style={{ display: "flex", gap: 6 }}>
              {identity.exists && (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={busy}
                  onClick={() => void handleReplaceIdentity()}
                >
                  Replace Identity
                </button>
              )}
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setShowNewForm((v) => !v)}
              >
                + New Identity
              </button>
            </div>
          </div>

          {showNewForm && (
            <form onSubmit={handleInit} style={{ display: "flex", gap: 8, marginTop: 4 }}>
              <input
                className="input"
                placeholder="Label (e.g. work, personal)"
                value={newLabel}
                onChange={(e) => setNewLabel(e.target.value)}
              />
              <button type="submit" className="btn btn-primary shrink-0" disabled={busy}>
                Create
              </button>
            </form>
          )}

          {identities.length > 0 && (
            <div
              className="list-stack"
              style={{
                maxHeight: 200,
                overflowY: "auto",
                paddingRight: 2,
              }}
            >
              {identities.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  className="list-row"
                  disabled={busy}
                  onClick={() => void handleSwitch(item.id)}
                  style={{
                    flexShrink: 0,
                    width: "100%",
                    borderColor: item.active ? "var(--ring-active)" : undefined,
                    background: item.active ? "rgba(99, 102, 241, 0.08)" : undefined,
                  }}
                >
                  <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-start", minWidth: 0, flex: 1 }}>
                    <span style={{ fontSize: 13, fontWeight: 600 }}>
                      {item.active ? "● " : ""}
                      {item.label}
                    </span>
                    <span className="mono truncate" style={{ fontSize: 11.5, color: "var(--text-muted)", maxWidth: "100%" }}>
                      {item.nodeId}
                    </span>
                  </div>
                  <span className="pill pill-emerald shrink-0" style={{ fontSize: 11 }}>
                    {item.backend}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Replace Identity Report */}
        {replaceReport && (
          <div
            style={{
              padding: 12,
              borderRadius: "var(--radius-md)",
              border: "1px solid var(--amber-border)",
              background: "var(--amber-bg)",
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <strong style={{ fontSize: 13 }}>Identity Replaced &amp; Verified</strong>
              {replaceReport.canRetireOld && !retiredOld && (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={busy}
                  onClick={() => void handleRetireOld()}
                >
                  Retire Old Identity
                </button>
              )}
              {retiredOld && (
                <span className="pill pill-emerald" style={{ fontSize: 11 }}>
                  Old Identity Retired
                </span>
              )}
            </div>
            <div style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.45 }}>
              {replaceReport.warning}
            </div>
            <div className="mono" style={{ fontSize: 11.5, wordBreak: "break-word" }}>
              Save new 24-word phrase: {replaceReport.newMnemonic}
            </div>
            {replaceReport.repos.length > 0 && (
              <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                {replaceReport.repos.map((r) => (
                  <div key={r.path} className="list-row" style={{ padding: "6px 10px" }}>
                    <span className="mono truncate" style={{ fontSize: 12 }}>{r.name}</span>
                    <span
                      className={`pill ${r.status === "rewrapped_and_verified" ? "pill-emerald" : r.status === "failed" ? "pill-rose" : "pill-amber"}`}
                      style={{ fontSize: 11 }}
                    >
                      {r.status}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Active Permanent NodeId */}
        {identity.exists && identity.nodeId ? (
          <div className="field">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="field-label">
                Permanent Device ID {identity.label ? `(${identity.label})` : ""}
              </span>
              {identity.backend && (
                <span className="pill pill-emerald" style={{ fontSize: 11 }}>
                  {identity.backend}
                </span>
              )}
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <span
                className="input mono truncate"
                style={{ flex: 1, fontSize: 12, display: "flex", alignItems: "center" }}
                title={identity.nodeId}
              >
                {identity.nodeId}
              </span>
              <button
                type="button"
                className="btn btn-secondary shrink-0"
                onClick={() => copyWithFeedback(identity.nodeId!, "Device ID", "nodeid")}
              >
                {copiedKey === "nodeid" ? "Copied!" : "Copy"}
              </button>
            </div>
          </div>
        ) : (
          <div className="banner-amber" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
            <span style={{ fontSize: 12.5 }}>No persistent identity found in OS keychain.</span>
            <button type="button" className="btn btn-primary shrink-0" disabled={busy} onClick={() => void handleInit()}>
              Create 24-Word Identity
            </button>
          </div>
        )}

        {createdMnemonic && (
          <div className="banner-amber" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <strong style={{ fontSize: 12.5 }}>Save this 24-word recovery phrase offline:</strong>
            <div className="mono" style={{ fontSize: 12, lineHeight: 1.6, wordBreak: "break-word" }}>
              {createdMnemonic}
            </div>
            <button
              type="button"
              className="btn btn-secondary"
              style={{ alignSelf: "flex-start" }}
              onClick={() => copyWithFeedback(createdMnemonic, "24-word phrase", "created")}
            >
              {copiedKey === "created" ? "Copied!" : "Copy Phrase"}
            </button>
          </div>
        )}

        {/* Backup / Export Section */}
        {identity.exists && (
          <div style={{ display: "flex", flexDirection: "column", gap: 10, borderTop: "1px solid var(--border-hairline)", paddingTop: 12 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 12.5 }}>
                <input
                  type="checkbox"
                  checked={confirmReveal}
                  onChange={(e) => {
                    setConfirmReveal(e.target.checked);
                    if (!e.target.checked) setRevealedSecret(null);
                  }}
                />
                <span>I confirm nobody can see my screen</span>
              </label>
              <div className="segmented" style={{ width: 220, gridTemplateColumns: "1fr 1fr" }}>
                <button
                  type="button"
                  className={exportFormat === "mnemonic" ? "active" : ""}
                  onClick={() => {
                    setExportFormat("mnemonic");
                    if (confirmReveal && revealedSecret) void handleReveal("mnemonic");
                  }}
                >
                  24 Words
                </button>
                <button
                  type="button"
                  className={exportFormat === "hex" ? "active" : ""}
                  onClick={() => {
                    setExportFormat("hex");
                    if (confirmReveal && revealedSecret) void handleReveal("hex");
                  }}
                >
                  Hex Key
                </button>
              </div>
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={!confirmReveal || busy}
                onClick={() => void handleReveal(exportFormat)}
              >
                Reveal {exportFormat === "hex" ? "Private Key (Hex)" : "24-Word Recovery Phrase"}
              </button>
              {revealedSecret && (
                <>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() =>
                      copyWithFeedback(
                        revealedSecret,
                        exportFormat === "hex" ? "Private Key (Hex)" : "24-word phrase",
                        "revealed"
                      )
                    }
                  >
                    {copiedKey === "revealed" ? "Copied!" : "Copy"}
                  </button>
                  <span className="mono" style={{ fontSize: 11.5, color: "var(--amber-text)" }}>
                    Hides &amp; clears clipboard in {revealSecondsLeft}s
                  </span>
                </>
              )}
            </div>
            {revealedSecret && (
              <div
                className="mono"
                style={{
                  fontSize: 12,
                  padding: 10,
                  background: "var(--bg-hover)",
                  borderRadius: 8,
                  lineHeight: 1.6,
                  wordBreak: "break-all",
                }}
              >
                {revealedSecret}
              </div>
            )}
          </div>
        )}

        {/* Import Section */}
        <form
          onSubmit={handleImport}
          style={{ display: "flex", flexDirection: "column", gap: 8, borderTop: "1px solid var(--border-hairline)", paddingTop: 12 }}
        >
          <span className="field-label">Import from 24 Words or 64-Char Hex Key</span>
          <input
            className="input"
            placeholder="Optional label (e.g. laptop, recovery)"
            value={importLabel}
            onChange={(e) => setImportLabel(e.target.value)}
          />
          <textarea
            className="textarea mono"
            rows={2}
            placeholder="word1 word2 ... word24  OR  64-char hex private key"
            value={importInput}
            onChange={(e) => setImportInput(e.target.value)}
          />
          <button type="submit" className="btn btn-secondary" disabled={busy || !importInput.trim()}>
            Import Identity
          </button>
        </form>
      </div>
    </div>
  );
}
