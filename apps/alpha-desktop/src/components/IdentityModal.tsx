import { useEffect, useState } from "react";
import { alphaApi } from "../api/tauri";
import type { IdentityRecordItem, IdentityShow } from "../types/alpha";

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
  const [newLabel, setNewLabel] = useState("");
  const [showNewForm, setShowNewForm] = useState(false);
  const [createdMnemonic, setCreatedMnemonic] = useState<string | null>(null);
  const [confirmReveal, setConfirmReveal] = useState(false);
  const [exportFormat, setExportFormat] = useState<"mnemonic" | "hex">("mnemonic");
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);
  const [importInput, setImportInput] = useState("");
  const [importLabel, setImportLabel] = useState("");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const loadList = async () => {
    try {
      const res = await alphaApi.identityList();
      setIdentities(res.identities);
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
      setError(err instanceof Error ? err.message : String((err as { message?: string }).message ?? err));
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
      setError(err instanceof Error ? err.message : String((err as { message?: string }).message ?? err));
    } finally {
      setBusy(false);
    }
  };

  const handleReveal = async (fmt: "mnemonic" | "hex" = exportFormat) => {
    if (!confirmReveal) return;
    setBusy(true);
    setError(null);
    try {
      const res = await alphaApi.identityExport(true, fmt);
      setRevealedSecret(res.mnemonic);
    } catch (err) {
      setError(err instanceof Error ? err.message : String((err as { message?: string }).message ?? err));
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
      const msg =
        typeof err === "object" && err !== null && "message" in err
          ? String((err as { message: unknown }).message)
          : String(err);
      setError(msg);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="palette-backdrop"
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 50,
        background: "rgba(0, 0, 0, 0.62)",
        backdropFilter: "blur(6px)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: 20,
      }}
      onClick={onClose}
    >
      <div
        className="palette-modal"
        style={{
          width: "100%",
          maxWidth: 600,
          maxHeight: "88vh",
          overflowY: "auto",
          padding: 24,
          display: "flex",
          flexDirection: "column",
          gap: 16,
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
          <div className="truncate">
            <h2 className="card-title" style={{ margin: 0 }}>
              Device Identities & Recovery
            </h2>
            <p className="card-subtitle truncate" style={{ marginTop: 4 }}>
              Persistent Ed25519 NodeIds & cross-platform keychain storage
            </p>
          </div>
          <button type="button" className="btn btn-secondary shrink-0" onClick={onClose}>
            Close
          </button>
        </div>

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
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span className="field-label">Saved Identities</span>
            <button
              type="button"
              className="btn btn-secondary"
              style={{ fontSize: 11, padding: "4px 10px" }}
              onClick={() => setShowNewForm((v) => !v)}
            >
              + New Identity
            </button>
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
            <div className="list-stack" style={{ maxHeight: 150, overflowY: "auto" }}>
              {identities.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  className="list-row"
                  disabled={busy}
                  onClick={() => void handleSwitch(item.id)}
                  style={{
                    borderColor: item.active ? "var(--ring-active)" : undefined,
                  }}
                >
                  <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-start", minWidth: 0 }}>
                    <span style={{ fontSize: 12, fontWeight: 600 }}>
                      {item.active ? "● " : ""}
                      {item.label}
                    </span>
                    <span className="mono truncate" style={{ fontSize: 11, color: "var(--text-muted)", maxWidth: "100%" }}>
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

        {/* Active Permanent NodeId */}
        {identity.exists && identity.nodeId ? (
          <div className="field">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="field-label">
                Permanent NodeId {identity.label ? `(${identity.label})` : ""}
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
                style={{ flex: 1, fontSize: 12, display: "block" }}
                title={identity.nodeId}
              >
                {identity.nodeId}
              </span>
              <button
                type="button"
                className="btn btn-secondary shrink-0"
                onClick={() => copyWithFeedback(identity.nodeId!, "NodeId", "nodeid")}
              >
                {copiedKey === "nodeid" ? "Copied!" : "Copy"}
              </button>
            </div>
          </div>
        ) : (
          <div className="banner-amber" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
            <span style={{ fontSize: 12 }}>No persistent identity found in OS keychain.</span>
            <button type="button" className="btn btn-primary shrink-0" disabled={busy} onClick={() => void handleInit()}>
              Create 24-Word Identity
            </button>
          </div>
        )}

        {createdMnemonic && (
          <div className="banner-amber" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <strong style={{ fontSize: 12 }}>Save this 24-word recovery phrase offline:</strong>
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
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 12 }}>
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
            <div style={{ display: "flex", gap: 8 }}>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={!confirmReveal || busy}
                onClick={() => void handleReveal(exportFormat)}
              >
                Reveal {exportFormat === "hex" ? "Private Key (Hex)" : "24-Word Recovery Phrase"}
              </button>
              {revealedSecret && (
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
            className="input mono"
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
