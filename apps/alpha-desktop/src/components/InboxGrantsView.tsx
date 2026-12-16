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
            <h2 className="card-title">Zero-Knowledge Encrypted Inbox</h2>
            <p className="card-subtitle">X25519 + XChaCha20-Poly1305 + Ed25519 authenticated envelopes</p>
          </div>
          <button
            type="button"
            className="lock-btn mono"
            onClick={() => onCopy(inboxPubkey, "Inbox X25519 Public Key")}
          >
            Copy Key
          </button>
        </div>

        <div className="list-row">
          <span className="mono" style={{ fontSize: 11, overflow: "hidden", textOverflow: "ellipsis" }}>
            {inboxPubkey}
          </span>
        </div>

        <form onSubmit={handleSeal} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div className="field">
            <label className="field-label" htmlFor="inbox-recip">
              Recipient X25519 Public Key (Hex)
            </label>
            <input
              id="inbox-recip"
              className="input mono"
              value={recipPk}
              onChange={(e) => setRecipPk(e.target.value)}
            />
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 2fr", gap: 8 }}>
            <input
              className="input mono"
              placeholder="Branch"
              value={branch}
              onChange={(e) => setBranch(e.target.value)}
            />
            <input
              className="input"
              placeholder="Contribution summary"
              value={msg}
              onChange={(e) => setMsg(e.target.value)}
            />
          </div>
          <textarea
            className="textarea mono"
            placeholder="Patch or contribution payload..."
            value={payload}
            onChange={(e) => setPayload(e.target.value)}
          />
          <button type="submit" className="btn btn-primary" disabled={busy || !msg.trim()}>
            Seal External Contribution
          </button>
        </form>

        <form onSubmit={handleOpen} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <label className="field-label" htmlFor="sealed-hex">
            Decrypt Incoming Sealed Envelope (Hex)
          </label>
          <textarea
            id="sealed-hex"
            className="textarea mono"
            placeholder="Paste sealed CBOR hex..."
            value={sealedHex}
            onChange={(e) => setSealedHex(e.target.value)}
          />
          <button type="submit" className="btn btn-secondary" disabled={busy || !sealedHex.trim()}>
            Decrypt & Verify Sender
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
          <h2 className="card-title">Guest Read Grants</h2>
          <p className="card-subtitle">Time-bounded, quota-enforced signed capability tokens</p>
        </div>

        <form onSubmit={handleIssue} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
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
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <span className="field-label">TTL (Minutes)</span>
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
              <span className="field-label">Max Downloads</span>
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

          <div className="field">
            <label className="field-label" htmlFor="grant-relay">
              Relay URL for Shareable Link (Optional)
            </label>
            <input
              id="grant-relay"
              className="input mono"
              placeholder="http://127.0.0.1:8787"
              value={relayUrl}
              onChange={(e) => setRelayUrl(e.target.value)}
            />
          </div>

          <button type="submit" className="btn btn-primary" disabled={busy}>
            Issue Signed Guest Grant
          </button>
        </form>

        <div className="list-stack">
          {grants.length === 0 ? (
            <div className="empty-state">No guest grants issued in this session.</div>
          ) : (
            grants.map((g) => (
              <div key={g.id} className="list-row">
                <div>
                  <div style={{ fontWeight: 500 }} className="mono">
                    {g.id} · {g.remainingDownloads}/{g.maxDownloads} left
                  </div>
                  <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                    guest:{g.guestPubkeyHex.slice(0, 12)} · exp {new Date(g.expiresAt).toLocaleTimeString()}
                  </div>
                </div>
                <div style={{ display: "flex", gap: 6 }}>
                  {g.shareUrl && (
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() => onCopy(g.shareUrl!, "Shareable Link")}
                    >
                      Copy Shareable Link
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-secondary"
                    disabled={busy || g.remainingDownloads === 0}
                    onClick={() => onVerifyGrant(g.grantCborHex, g.guestPubkeyHex)}
                  >
                    Consume & Verify
                  </button>
                </div>
              </div>
            ))
          )}
        </div>

        <form onSubmit={handleFetchShare} style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <label className="field-label" htmlFor="fetch-share-url">
            Fetch Shared Link
          </label>
          <div style={{ display: "flex", gap: 8 }}>
            <input
              id="fetch-share-url"
              className="input mono"
              placeholder="https://relay.example.com/v1/share/..."
              value={fetchUrl}
              onChange={(e) => setFetchUrl(e.target.value)}
            />
            <button type="submit" className="btn btn-secondary" disabled={busy || !fetchUrl.trim()}>
              Fetch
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
