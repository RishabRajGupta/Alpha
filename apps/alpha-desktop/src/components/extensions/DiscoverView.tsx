import { useState } from "react";
import { alphaApi, normalizeError } from "../../api/tauri";
import type { ExtensionPreview, RegistrySearchResult } from "../../types/alpha";

interface Props {
  busy: boolean;
  catalogUrl: string | null;
  onSaveCatalogUrl: (url: string | null) => Promise<void>;
  onPreviewReady: (preview: ExtensionPreview) => void;
  onError: (title: string, err: unknown) => void;
}

const PAGE_SIZE = 12;

export function DiscoverView({
  busy,
  catalogUrl,
  onSaveCatalogUrl,
  onPreviewReady,
  onError,
}: Props) {
  const [source, setSource] = useState<"openvsx" | "catalog">("openvsx");
  const [query, setQuery] = useState("");
  const [catalogInput, setCatalogInput] = useState(catalogUrl ?? "");
  const [loading, setLoading] = useState(false);
  const [stagingId, setStagingId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<RegistrySearchResult | null>(null);
  const [offset, setOffset] = useState(0);

  const runSearch = async (nextOffset = 0, src = source) => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await alphaApi.registrySearch(src, query, nextOffset, PAGE_SIZE);
      setResult(res);
      setOffset(nextOffset);
    } catch (err) {
      const norm = normalizeError(err);
      setErrorMsg(`${norm.code}: ${norm.message}`);
      onError("Extension search failed", err);
    } finally {
      setLoading(false);
    }
  };

  const handlePrepare = async (id: string, version: string) => {
    setStagingId(id);
    try {
      const preview = await alphaApi.prepareRegistryExtension(source, id, version);
      onPreviewReady(preview);
    } catch (err) {
      onError("Prepare extension failed", err);
    } finally {
      setStagingId(null);
    }
  };

  const handleSaveCatalog = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await onSaveCatalogUrl(catalogInput.trim() || null);
    } catch (err) {
      onError("Catalog URL error", err);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card" style={{ padding: 14, display: "flex", flexDirection: "column", gap: 12 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <div className="segmented" style={{ width: 240 }}>
            <button
              type="button"
              className={source === "openvsx" ? "active" : ""}
              onClick={() => {
                setSource("openvsx");
                setResult(null);
                setErrorMsg(null);
              }}
            >
              Open VSX
            </button>
            <button
              type="button"
              className={source === "catalog" ? "active" : ""}
              onClick={() => {
                setSource("catalog");
                setResult(null);
                setErrorMsg(null);
              }}
            >
              Custom Catalog
            </button>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runSearch(0);
            }}
            style={{ display: "flex", gap: 8, flex: 1, minWidth: 240 }}
          >
            <input
              className="input"
              autoCorrect="off"
              autoCapitalize="off"
              autoComplete="off"
              spellCheck={false}
              placeholder={
                source === "openvsx"
                  ? "Search Open VSX themes & snippets…"
                  : "Filter custom catalog…"
              }
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <button type="submit" className="btn btn-primary shrink-0" disabled={loading || busy}>
              {loading ? "Searching…" : "Search"}
            </button>
          </form>
        </div>

        {source === "catalog" && (
          <form onSubmit={(e) => void handleSaveCatalog(e)} style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <input
              className="input mono"
              autoCorrect="off"
              autoCapitalize="off"
              autoComplete="off"
              spellCheck={false}
              placeholder="https://example.com/alpha-catalog.json"
              value={catalogInput}
              onChange={(e) => setCatalogInput(e.target.value)}
            />
            <button type="submit" className="btn btn-secondary shrink-0" disabled={busy}>
              Save Catalog URL
            </button>
          </form>
        )}

        <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
          No network requests occur until you click Search, Page, or Inspect. Compatibility is unknown until a package is inspected.
        </div>
      </div>

      {errorMsg && (
        <div className="banner-rose" style={{ padding: "10px 12px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
          <span className="mono" style={{ fontSize: 12 }}>{errorMsg}</span>
          <button type="button" className="btn btn-secondary btn-sm shrink-0" onClick={() => void runSearch(offset)}>
            Retry
          </button>
        </div>
      )}

      {!loading && !errorMsg && result === null && (
        <div className="empty-state">
          Enter a query and click <strong>Search</strong> to browse {source === "openvsx" ? "Open VSX" : "your custom HTTPS catalog"}.
        </div>
      )}

      {!loading && result && result.items.length === 0 && (
        <div className="empty-state">No extensions matched your search.</div>
      )}

      {result && result.items.length > 0 && (
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div className="list-stack">
            {result.items.map((item) => (
              <div key={`${item.id}@${item.version}`} className="list-row" style={{ gap: 12, alignItems: "center" }}>
                <div style={{ minWidth: 0, flex: 1, display: "flex", flexDirection: "column", gap: 3 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span style={{ fontWeight: 600, fontSize: 13.5 }}>{item.displayName}</span>
                    <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      {item.id} · v{item.version}
                    </span>
                    <span className="pill" style={{ fontSize: 11 }}>
                      {item.compatibility}
                    </span>
                  </div>
                  {item.description && (
                    <span style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                      {item.description}
                    </span>
                  )}
                </div>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm shrink-0"
                  disabled={busy || stagingId === item.id}
                  onClick={() => void handlePrepare(item.id, item.version)}
                >
                  {stagingId === item.id ? "Inspecting…" : "Inspect & Install"}
                </button>
              </div>
            ))}
          </div>

          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", fontSize: 12, color: "var(--text-muted)" }}>
            <span>
              Showing {offset + 1}–{Math.min(offset + result.items.length, result.totalSize)} of {result.totalSize}
            </span>
            <div style={{ display: "flex", gap: 8 }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={loading || offset === 0}
                onClick={() => void runSearch(Math.max(0, offset - PAGE_SIZE))}
              >
                Prev
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={loading || offset + PAGE_SIZE >= result.totalSize}
                onClick={() => void runSearch(offset + PAGE_SIZE)}
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
