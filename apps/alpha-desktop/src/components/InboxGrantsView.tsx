import { useState } from "react";
import type { DecryptedInbox, GrantItem } from "../types/alpha";

interface Props {
  inboxPubkey: string;
  grants: GrantItem[];
  busy: boolean;
  onSeal: (recipientPk: string, branch: string, message: string, payload: string) => Promise<string>;
  onOpen: (sealedHex: string) => Promise<DecryptedInbox>;
  onIssueGrant: (
    subject: string,
    ttlSecs: number,
    maxDownloads: number,
    relayUrl?: string
  ) => Promise<void>;
  onVerifyGrant: (grantHex: string, guestPkHex: string) => Promise<void>;
  onFetchShareUrl: (shareUrl: string) => Promise<string>;
  onCopy: (text: string, label: string) => void;
}

export function InboxGrantsView({
  inboxPubkey,
  grants,
  busy,
  onSeal,
  onOpen,
  onIssueGrant,
  onVerifyGrant,
  onFetchShareUrl,
  onCopy,
}: Props) {
  const [recipPk, setRecipPk] = useState(inboxPubkey);
  const [branch, setBranch] = useState("main");
  const [msg, setMsg] = useState("");
  const [payload, setPayload] = useState("");
  const [sealedHex, setSealedHex] = useState("");
  const [decrypted, setDecrypted] = useState<DecryptedInbox | null>(null);

  const [subject, setSubject] = useState(inboxPubkey);
  const [ttlMins, setTtlMins] = useState(60);
  const [maxDownloads, setMaxDownloads] = useState(3);
  const [relayUrl, setRelayUrl] = useState("");
  const [fetchUrl, setFetchUrl] = useState("");
  const [fetchedShare, setFetchedShare] = useState<string | null>(null);

  const handleSeal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!recipPk.trim() || !msg.trim() || busy) return;
    const hex = await onSeal(recipPk.trim(), branch.trim() || "main", msg.trim(), payload);
    setSealedHex(hex);
  };

  const handleOpen = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sealedHex.trim() || busy) return;
    const dec = await onOpen(sealedHex.trim());
    setDecrypted(dec);
  };

  const handleIssue = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!subject.trim() || busy) return;
    await onIssueGrant(subject.trim(), ttlMins * 60, maxDownloads, relayUrl.trim() || undefined);
  };

  const handleFetchShare = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!fetchUrl.trim() || busy) return;
    const data = await onFetchShareUrl(fetchUrl.trim());
    setFetchedShare(data);
  };

  return (
    <div className="grid-2">
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Send or Open a Private Drop</h2>
            <p className="card-subtitle">
              Send an encrypted patch or note to a collaborator, or open one sent to you
            </p>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => onCopy(inboxPubkey, "Share Key")}
          >
            Copy My Key
          </button>
        </div>

        <form onSubmit={handleSeal} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 2fr", gap: 8 }}>
            <input
              className="input mono"
              placeholder="Target branch"
              value={branch}
              onChange={(e) => setBranch(e.target.value)}
            />
            <input
              className="input"
              placeholder="Short summary of your changes..."
              value={msg}
              onChange={(e) => setMsg(e.target.value)}
            />
          </div>
          <textarea
            className="textarea mono"
            placeholder="Paste patch, diff, or message..."
            value={payload}
            onChange={(e) => setPayload(e.target.value)}
          />

          <details style={{ fontSize: 12, color: "var(--text-secondary)" }}>
            <summary style={{ cursor: "pointer", userSelect: "none", padding: "4px 0" }}>
              Advanced (recipient key)
            </summary>
            <div className="field" style={{ marginTop: 8 }}>
              <label className="field-label" htmlFor="inbox-recip">
                Recipient X25519 Public Key (Hex)
              </label>
              <input
                id="inbox-recip"
                className="input mono"
                value={recipPk}
                onChange={(e) => setRecipPk(e.target.value)}
              />
              <div className="mono truncate" style={{ fontSize: 11, color: "var(--text-muted)" }} title={inboxPubkey}>
                Your key: {inboxPubkey}
              </div>
            </div>
          </details>

          <button type="submit" className="btn btn-primary" disabled={busy || !msg.trim()} style={{ opacity: busy || !msg.trim() ? 0.65 : 1 }}>
            Encrypt &amp; Package Drop
          </button>
        </form>

        <form onSubmit={handleOpen} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <label className="field-label" htmlFor="sealed-hex">
            Open Received Drop
          </label>
          <textarea
            id="sealed-hex"
            className="textarea mono"
            placeholder="Paste encrypted drop code..."
            value={sealedHex}
            onChange={(e) => setSealedHex(e.target.value)}
          />
          <button
            type="submit"
            className="btn btn-secondary"
            disabled={busy || !sealedHex.trim()}
            style={{ borderColor: "var(--border-strong)", opacity: busy || !sealedHex.trim() ? 0.72 : 1 }}
          >
            Decrypt &amp; Verify Sender
          </button>
        </form>

        {decrypted && (
          <div className="list-row" style={{ flexDirection: "column", alignItems: "flex-start" }}>
            <div style={{ display: "flex", justifyContent: "space-between", width: "100%" }}>
              <span style={{ fontWeight: 600 }}>{decrypted.message}</span>
              <span className="pill pill-emerald mono">{decrypted.targetBranch}</span>
            </div>
            <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
              sender:{decrypted.senderPubkeyHex.slice(0, 16)} · {decrypted.payloadSize} bytes
            </div>
          </div>
        )}
      </section>

      <section className="card">
        <div>
          <h2 className="card-title">Share a Read-Only Link</h2>
          <p className="card-subtitle">
            Create an expiring, download-capped guest link or fetch one shared with you
          </p>
        </div>

        <form onSubmit={handleIssue} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div className="field">
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <span className="field-label">Expires After</span>
              <span className="mono" style={{ fontSize: 12 }}>{ttlMins} min</span>
            </div>
            <input
              type="range"
              min={5}
              max={1440}
              step={5}
              value={ttlMins}
              onChange={(e) => setTtlMins(Number(e.target.value))}
            />
          </div>

          <div className="field">
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <span className="field-label">Download Limit</span>
              <span className="mono" style={{ fontSize: 12 }}>{maxDownloads}</span>
            </div>
            <input
              type="range"
              min={1}
              max={25}
              value={maxDownloads}
              onChange={(e) => setMaxDownloads(Number(e.target.value))}
            />
          </div>

          <details style={{ fontSize: 12, color: "var(--text-secondary)" }}>
            <summary style={{ cursor: "pointer", userSelect: "none", padding: "4px 0" }}>
              Advanced (guest key &amp; relay)
            </summary>
            <div style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 8 }}>
              <div className="field">
                <label className="field-label" htmlFor="grant-subject">
                  Guest Subject / Ed25519 Pubkey
                </label>
                <input
                  id="grant-subject"
                  className="input mono"
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="grant-relay">
                  Relay URL (Optional)
                </label>
                <input
                  id="grant-relay"
                  className="input mono"
                  placeholder="http://127.0.0.1:8787"
                  value={relayUrl}
                  onChange={(e) => setRelayUrl(e.target.value)}
                />
              </div>
            </div>
          </details>

          <button type="submit" className="btn btn-primary" disabled={busy}>
            Create Share Link
          </button>
        </form>

        <div className="list-stack">
          {grants.length === 0 ? (
            <div className="empty-state">
              No share links created yet. Choose an expiry and download limit above to issue one.
            </div>
          ) : (
            grants.map((g) => (
              <div key={g.id} className="list-row">
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontWeight: 500 }} className="mono truncate">
                    {g.id} · {g.remainingDownloads}/{g.maxDownloads} left
                  </div>
                  <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                    exp {new Date(g.expiresAt).toLocaleTimeString()}
                  </div>
                </div>
                <div style={{ display: "flex", gap: 6 }} className="shrink-0">
                  {g.shareUrl && (
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => onCopy(g.shareUrl!, "Shareable Link")}
                    >
                      Copy Link
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={busy || g.remainingDownloads === 0}
                    onClick={() => onVerifyGrant(g.grantCborHex, g.guestPubkeyHex)}
                  >
                    Verify
                  </button>
                </div>
              </div>
            ))
          )}
        </div>

        <form onSubmit={handleFetchShare} style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <label className="field-label" htmlFor="fetch-share-url">
            Open a Share Link
          </label>
          <div style={{ display: "flex", gap: 8 }}>
            <input
              id="fetch-share-url"
              className="input mono"
              placeholder="Paste share link URL..."
              value={fetchUrl}
              onChange={(e) => setFetchUrl(e.target.value)}
            />
            <button type="submit" className="btn btn-secondary" disabled={busy || !fetchUrl.trim()}>
              Open
            </button>
          </div>
          {fetchedShare !== null && (
            <div className="list-row mono" style={{ fontSize: 11 }}>
              {fetchedShare}
            </div>
          )}
        </form>
      </section>
    </div>
  );
}
