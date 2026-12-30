import * as pdfjsLib from "pdfjs-dist";
import { useEffect, useMemo, useRef, useState } from "react";
import { alphaApi, normalizeError } from "../api/tauri";
import type { BinaryFileData, MacAppInfo } from "../types/alpha";

pdfjsLib.GlobalWorkerOptions.workerSrc = new URL(
  "pdfjs-dist/build/pdf.worker.min.mjs",
  import.meta.url
).toString();

interface Props {
  relPath: string;
  textContent?: string;
  mode?: "binary" | "markdown" | "json" | "csv" | "html";
  onOpenWithRequest: (relPath: string, appBundlePath?: string, isExec?: boolean) => void;
  onReveal: (relPath: string) => void;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function parseCsvRows(text: string): string[][] {
  return text
    .split(/\r?\n/)
    .filter((l) => l.length > 0)
    .slice(0, 500)
    .map((line) => {
      const cells: string[] = [];
      let cur = "";
      let inQuotes = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (ch === '"') {
          if (inQuotes && line[i + 1] === '"') {
            cur += '"';
            i++;
          } else {
            inQuotes = !inQuotes;
          }
        } else if (ch === "," && !inQuotes) {
          cells.push(cur);
          cur = "";
        } else {
          cur += ch;
        }
      }
      cells.push(cur);
      return cells;
    });
}

function SafeMarkdownView({ source }: { source: string }) {
  const blocks = useMemo(() => {
    const lines = source.split(/\r?\n/);
    const out: Array<{ kind: string; text: string }> = [];
    let inCode = false;
    let codeBuf: string[] = [];
    for (const line of lines) {
      if (line.trim().startsWith("```")) {
        if (inCode) {
          out.push({ kind: "code", text: codeBuf.join("\n") });
          codeBuf = [];
          inCode = false;
        } else {
          inCode = true;
        }
        continue;
      }
      if (inCode) {
        codeBuf.push(line);
        continue;
      }
      if (line.startsWith("### ")) out.push({ kind: "h3", text: line.slice(4) });
      else if (line.startsWith("## ")) out.push({ kind: "h2", text: line.slice(3) });
      else if (line.startsWith("# ")) out.push({ kind: "h1", text: line.slice(2) });
      else if (line.trim().startsWith("- ") || line.trim().startsWith("* ")) {
        out.push({ kind: "li", text: line.trim().slice(2) });
      } else {
        out.push({ kind: "p", text: line });
      }
    }
    if (codeBuf.length > 0) out.push({ kind: "code", text: codeBuf.join("\n") });
    return out;
  }, [source]);

  return (
    <div style={{ padding: 24, overflowY: "auto", flex: 1, lineHeight: 1.65, fontSize: 14 }}>
      <div style={{ maxWidth: 760, margin: "0 auto", display: "flex", flexDirection: "column", gap: 10 }}>
        {blocks.map((b, idx) => {
          if (b.kind === "h1") {
            return <h1 key={idx} style={{ fontSize: 22, fontWeight: 700, margin: "12px 0 4px" }}>{b.text}</h1>;
          }
          if (b.kind === "h2") {
            return <h2 key={idx} style={{ fontSize: 18, fontWeight: 600, margin: "10px 0 4px" }}>{b.text}</h2>;
          }
          if (b.kind === "h3") {
            return <h3 key={idx} style={{ fontSize: 15, fontWeight: 600, margin: "8px 0 2px" }}>{b.text}</h3>;
          }
          if (b.kind === "code") {
            return (
              <pre
                key={idx}
                className="mono"
                style={{
                  background: "var(--bg-elevated)",
                  border: "1px solid var(--border-hairline)",
                  borderRadius: "var(--radius-md)",
                  padding: 12,
                  overflowX: "auto",
                  fontSize: 12.5,
                }}
              >
                {b.text}
              </pre>
            );
          }
          if (b.kind === "li") {
            return <div key={idx} style={{ paddingLeft: 16 }}>• {b.text}</div>;
          }
          if (!b.text.trim()) return <div key={idx} style={{ height: 6 }} />;
          return <p key={idx} style={{ margin: 0, color: "var(--text-secondary)" }}>{b.text}</p>;
        })}
      </div>
    </div>
  );
}

export function FileViewer({ relPath, textContent, mode = "binary", onOpenWithRequest, onReveal }: Props) {
  const [data, setData] = useState<BinaryFileData | null>(null);
  const [apps, setApps] = useState<MacAppInfo[]>([]);
  const [selectedApp, setSelectedApp] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pdfDoc, setPdfDoc] = useState<pdfjsLib.PDFDocumentProxy | null>(null);
  const [pageNum, setPageNum] = useState(1);
  const [numPages, setNumPages] = useState(0);
  const [pdfScale, setPdfScale] = useState(1.25);
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    let cancelled = false;
    void alphaApi
      .repoListAppsForFile(relPath)
      .then((list) => {
        if (cancelled) return;
        setApps(list);
        setSelectedApp(list[0]?.bundlePath ?? "");
      })
      .catch(() => {
        if (!cancelled) setApps([]);
      });
    return () => {
      cancelled = true;
    };
  }, [relPath]);

  useEffect(() => {
    if (mode !== "binary") {
      setData(null);
      setPdfDoc(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    setPdfDoc(null);
    setPageNum(1);
    setNumPages(0);
    void alphaApi
      .repoReadFileBytes(relPath)
      .then(async (res) => {
        if (cancelled) return;
        setData(res);
        if (res.mimeType === "application/pdf") {
          const u8 = new Uint8Array(res.bytes);
          const task = pdfjsLib.getDocument({
            data: u8,
            isEvalSupported: false,
            useSystemFonts: true,
          });
          const doc = await task.promise;
          if (!cancelled) {
            setPdfDoc(doc);
            setNumPages(doc.numPages);
          }
        }
      })
      .catch((err) => {
        if (!cancelled) setError(normalizeError(err).message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [relPath, mode]);

  useEffect(() => {
    if (!pdfDoc || !canvasRef.current) return;
    let cancelled = false;
    let renderTask: pdfjsLib.RenderTask | null = null;
    void pdfDoc.getPage(pageNum).then((page) => {
      if (cancelled || !canvasRef.current) return;
      const viewport = page.getViewport({ scale: pdfScale });
      const canvas = canvasRef.current;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      canvas.width = viewport.width;
      canvas.height = viewport.height;
      renderTask = page.render({ canvasContext: ctx, viewport, canvas });
      return renderTask.promise;
    }).catch(() => {});
    return () => {
      cancelled = true;
      renderTask?.cancel();
    };
  }, [pdfDoc, pageNum, pdfScale]);

  const blobUrl = useMemo(() => {
    if (!data || data.mimeType === "application/pdf" || data.mimeType === "application/octet-stream") {
      return null;
    }
    const blob = new Blob([new Uint8Array(data.bytes)], { type: data.mimeType });
    return URL.createObjectURL(blob);
  }, [data]);

  useEffect(() => {
    return () => {
      if (blobUrl) URL.revokeObjectURL(blobUrl);
    };
  }, [blobUrl]);

  if (mode === "markdown") {
    return <SafeMarkdownView source={textContent ?? ""} />;
  }

  if (mode === "json") {
    let formatted = textContent ?? "";
    try {
      formatted = JSON.stringify(JSON.parse(formatted), null, 2);
    } catch {
      // keep raw text if invalid JSON
    }
    return (
      <pre
        className="mono"
        style={{ flex: 1, margin: 0, padding: 18, overflow: "auto", fontSize: 13, lineHeight: 1.55 }}
      >
        {formatted}
      </pre>
    );
  }

  if (mode === "csv") {
    const rows = parseCsvRows(textContent ?? "");
    return (
      <div style={{ flex: 1, overflow: "auto", padding: 16 }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
          <tbody>
            {rows.map((row, rIdx) => (
              <tr
                key={rIdx}
                style={{
                  background: rIdx === 0 ? "var(--bg-elevated)" : undefined,
                  borderBottom: "1px solid var(--border-hairline)",
                }}
              >
                {row.map((cell, cIdx) => (
                  <td
                    key={cIdx}
                    className="mono"
                    style={{
                      padding: "6px 10px",
                      fontWeight: rIdx === 0 ? 600 : 400,
                      borderRight: "1px solid var(--border-hairline)",
                    }}
                  >
                    {cell}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  if (mode === "html") {
    return (
      <div className="empty-state" style={{ margin: 24 }}>
        <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>
          Active HTML preview is disabled for security
        </div>
        <div style={{ fontSize: 13, maxWidth: 460 }}>
          HTML scripts are never executed inside Alpha. Switch to <strong>Edit</strong> to inspect or edit the source, or open it in an external browser.
        </div>
      </div>
    );
  }

  if (loading) {
    return <div className="empty-state" style={{ margin: 24 }}>Loading preview…</div>;
  }
  if (error) {
    return (
      <div className="empty-state" style={{ margin: 24, color: "var(--status-red)" }}>
        {error}
      </div>
    );
  }
  if (!data) return null;

  if (data.mimeType === "application/pdf") {
    return (
      <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "6px 14px",
            borderBottom: "1px solid var(--border-hairline)",
            background: "var(--bg-elevated)",
            gap: 8,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={pageNum <= 1}
              onClick={() => setPageNum((p) => Math.max(1, p - 1))}
            >
              Prev
            </button>
            <span className="mono" style={{ fontSize: 12 }}>
              Page {pageNum} / {numPages || 1}
            </span>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={pageNum >= numPages}
              onClick={() => setPageNum((p) => Math.min(numPages, p + 1))}
            >
              Next
            </button>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setPdfScale((s) => Math.max(0.5, Number((s - 0.2).toFixed(2))))}
            >
              −
            </button>
            <span className="mono" style={{ fontSize: 12 }}>{Math.round(pdfScale * 100)}%</span>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setPdfScale((s) => Math.min(2.6, Number((s + 0.2).toFixed(2))))}
            >
              +
            </button>
          </div>
        </div>
        <div style={{ flex: 1, overflow: "auto", padding: 20, display: "flex", justifyContent: "center", alignItems: "flex-start" }}>
          <canvas ref={canvasRef} style={{ borderRadius: 6, boxShadow: "0 12px 32px rgba(0,0,0,0.45)" }} />
        </div>
      </div>
    );
  }

  if (data.mimeType.startsWith("image/") && blobUrl) {
    return (
      <div style={{ flex: 1, overflow: "auto", padding: 24, display: "flex", alignItems: "center", justifyContent: "center" }}>
        <img
          src={blobUrl}
          alt={relPath}
          style={{ maxWidth: "100%", maxHeight: "100%", objectFit: "contain", borderRadius: 8 }}
        />
      </div>
    );
  }

  if (data.mimeType.startsWith("audio/") && blobUrl) {
    return (
      <div style={{ flex: 1, padding: 28, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 14 }}>
        <div className="mono" style={{ fontSize: 13 }}>{relPath}</div>
        <audio controls src={blobUrl} style={{ width: "min(460px, 90%)" }} />
      </div>
    );
  }

  if (data.mimeType.startsWith("video/") && blobUrl) {
    return (
      <div style={{ flex: 1, padding: 20, display: "flex", alignItems: "center", justifyContent: "center" }}>
        <video controls src={blobUrl} style={{ maxWidth: "100%", maxHeight: "100%", borderRadius: 8 }} />
      </div>
    );
  }

  return (
    <div style={{ flex: 1, padding: 28, display: "flex", alignItems: "center", justifyContent: "center" }}>
      <div className="card" style={{ maxWidth: 460, width: "100%" }}>
        <div>
          <h3 className="card-title">{relPath.split("/").pop()}</h3>
          <p className="card-subtitle mono" style={{ marginTop: 4 }}>{relPath}</p>
        </div>
        <div className="list-row">
          <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>Size</span>
          <span className="mono" style={{ fontSize: 13 }}>{formatBytes(data.sizeBytes)}</span>
        </div>
        <div className="list-row">
          <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>Type</span>
          <span className="mono" style={{ fontSize: 13 }}>{data.mimeType}</span>
        </div>
        {apps.length > 0 && (
          <div style={{ display: "flex", gap: 8 }}>
            <select
              className="branch-select"
              style={{ flex: 1 }}
              value={selectedApp}
              onChange={(e) => setSelectedApp(e.target.value)}
            >
              {apps.map((a) => (
                <option key={a.bundlePath} value={a.bundlePath}>
                  {a.name}{a.isDefault ? " (Default)" : ""}
                </option>
              ))}
            </select>
            <button
              type="button"
              className="btn btn-primary shrink-0"
              onClick={() => onOpenWithRequest(relPath, selectedApp, data.isExecutableOrScript)}
            >
              Open With
            </button>
          </div>
        )}
        <div style={{ display: "flex", gap: 8 }}>
          <button
            type="button"
            className="btn btn-secondary"
            style={{ flex: 1 }}
            onClick={() => onOpenWithRequest(relPath, undefined, data.isExecutableOrScript)}
          >
            Open Default App
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            style={{ flex: 1 }}
            onClick={() => onReveal(relPath)}
          >
            Reveal in Finder
          </button>
        </div>
      </div>
    </div>
  );
}
