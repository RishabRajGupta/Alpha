import * as pdfjsLib from "pdfjs-dist";
import { useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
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
  const [pdfRotation, setPdfRotation] = useState(0);
  const [twoPageView, setTwoPageView] = useState(false);
  const [pdfTool, setPdfTool] = useState<"select" | "highlight" | "pen" | "eraser">("select");
  const [pdfColor, setPdfColor] = useState<string>("#facc15");
  const [pdfAnnotations, setPdfAnnotations] = useState<
    Record<
      number,
      Array<{
        id: string;
        kind: "highlight" | "pen";
        color: string;
        points: Array<{ x: number; y: number }>;
      }>
    >
  >({});
  const [undoStack, setUndoStack] = useState<Array<typeof pdfAnnotations>>([]);
  const [redoStack, setRedoStack] = useState<Array<typeof pdfAnnotations>>([]);
  const [isErasing, setIsErasing] = useState(false);
  const [activeStroke, setActiveStroke] = useState<{
    page: number;
    points: Array<{ x: number; y: number }>;
  } | null>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const canvasRef2 = useRef<HTMLCanvasElement>(null);
  const textLayerRef = useRef<HTMLDivElement>(null);
  const textLayerRef2 = useRef<HTMLDivElement>(null);
  const pageTextCacheRef = useRef<Map<number, string>>(new Map());
  const [pdfFindOpen, setPdfFindOpen] = useState(false);
  const [pdfFindQuery, setPdfFindQuery] = useState("");
  const [pdfFindHits, setPdfFindHits] = useState<Array<{ page: number; matches: number }>>([]);
  const [pdfFindIdx, setPdfFindIdx] = useState(0);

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
    pageTextCacheRef.current.clear();
    setPdfFindHits([]);
    setPdfFindIdx(0);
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
    try {
      const raw = localStorage.getItem(`alpha.pdfAnnot.v1:${relPath}`);
      setPdfAnnotations(raw ? (JSON.parse(raw) as typeof pdfAnnotations) : {});
    } catch {
      setPdfAnnotations({});
    }
    setUndoStack([]);
    setRedoStack([]);
  }, [relPath]);

  const persistAnnotations = (next: typeof pdfAnnotations) => {
    try {
      localStorage.setItem(`alpha.pdfAnnot.v1:${relPath}`, JSON.stringify(next));
    } catch {
      // ignore storage errors
    }
  };

  const updateAnnotations = (
    updater: (prev: typeof pdfAnnotations) => typeof pdfAnnotations,
    recordHistory = true
  ) => {
    setPdfAnnotations((prev) => {
      const next = updater(prev);
      if (next === prev) return prev;
      if (recordHistory) {
        setUndoStack((u) => [...u.slice(-49), prev]);
        setRedoStack([]);
      }
      persistAnnotations(next);
      return next;
    });
  };

  const handlePdfUndo = () => {
    setUndoStack((u) => {
      if (u.length === 0) return u;
      const previous = u[u.length - 1];
      setPdfAnnotations((curr) => {
        setRedoStack((r) => [...r.slice(-49), curr]);
        persistAnnotations(previous);
        return previous;
      });
      return u.slice(0, -1);
    });
  };

  const handlePdfRedo = () => {
    setRedoStack((r) => {
      if (r.length === 0) return r;
      const next = r[r.length - 1];
      setPdfAnnotations((curr) => {
        setUndoStack((u) => [...u.slice(-49), curr]);
        persistAnnotations(next);
        return next;
      });
      return r.slice(0, -1);
    });
  };

  useEffect(() => {
    if (!pdfDoc) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey)) return;
      const k = e.key.toLowerCase();
      if (k === "f") {
        const target = e.target as HTMLElement | null;
        if (target?.closest(".cm-editor") || target?.closest(".xterm")) return;
        e.preventDefault();
        e.stopPropagation();
        setPdfFindOpen((v) => !v);
        return;
      }
      if (k !== "z") return;
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.isContentEditable ||
          target.closest(".cm-editor"))
      ) {
        return;
      }
      e.preventDefault();
      e.stopPropagation();
      if (e.shiftKey) {
        handlePdfRedo();
      } else {
        handlePdfUndo();
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [pdfDoc, relPath]);

  // Scan document pages for in-document PDF find
  useEffect(() => {
    if (!pdfDoc) return;
    const q = pdfFindQuery.trim().toLowerCase();
    if (!q) {
      setPdfFindHits([]);
      setPdfFindIdx(0);
      return;
    }
    let cancelled = false;
    void (async () => {
      const hits: Array<{ page: number; matches: number }> = [];
      for (let p = 1; p <= pdfDoc.numPages; p++) {
        if (cancelled) return;
        let pageText = pageTextCacheRef.current.get(p);
        if (pageText === undefined) {
          const page = await pdfDoc.getPage(p);
          const content = await page.getTextContent();
          pageText = content.items
            .map((it) => ("str" in it ? it.str : ""))
            .join(" ")
            .toLowerCase();
          pageTextCacheRef.current.set(p, pageText);
        }
        let count = 0;
        let pos = 0;
        while ((pos = pageText.indexOf(q, pos)) !== -1) {
          count++;
          pos += q.length;
        }
        if (count > 0) hits.push({ page: p, matches: count });
      }
      if (cancelled) return;
      setPdfFindHits(hits);
      setPdfFindIdx(0);
      if (hits.length > 0) {
        setPageNum(hits[0].page);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [pdfDoc, pdfFindQuery]);

  useEffect(() => {
    if (!pdfDoc) return;
    let cancelled = false;
    const tasks: Array<pdfjsLib.RenderTask> = [];
    const textLayers: Array<pdfjsLib.TextLayer> = [];
    const q = pdfFindQuery.trim().toLowerCase();

    const renderInto = (
      pageNo: number,
      canvas: HTMLCanvasElement | null,
      textContainer: HTMLDivElement | null
    ) => {
      if (!canvas || pageNo < 1 || pageNo > pdfDoc.numPages) return;
      void pdfDoc
        .getPage(pageNo)
        .then(async (page) => {
          if (cancelled || !canvas) return;
          const dpr = Math.min(typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1, 3);
          const viewport = page.getViewport({ scale: pdfScale, rotation: pdfRotation });
          const ctx = canvas.getContext("2d");
          if (!ctx) return;
          const cssW = Math.floor(viewport.width);
          const cssH = Math.floor(viewport.height);
          canvas.width = Math.floor(viewport.width * dpr);
          canvas.height = Math.floor(viewport.height * dpr);
          canvas.style.width = `${cssW}px`;
          canvas.style.height = `${cssH}px`;
          const task = page.render({
            canvasContext: ctx,
            viewport,
            canvas,
            transform: dpr !== 1 ? [dpr, 0, 0, dpr, 0, 0] : undefined,
          });
          tasks.push(task);
          await task.promise;
          if (cancelled || !textContainer) return;
          textContainer.innerHTML = "";
          textContainer.style.width = `${cssW}px`;
          textContainer.style.height = `${cssH}px`;
          textContainer.style.setProperty("--scale-factor", String(pdfScale));
          const tl = new pdfjsLib.TextLayer({
            textContentSource: page.streamTextContent(),
            container: textContainer,
            viewport,
          });
          textLayers.push(tl);
          await tl.render();
          if (cancelled) return;
          if (q) {
            for (const div of tl.textDivs) {
              if ((div.textContent ?? "").toLowerCase().includes(q)) {
                div.classList.add("alpha-pdf-hit");
              }
            }
          }
        })
        .catch(() => {});
    };

    renderInto(pageNum, canvasRef.current, textLayerRef.current);
    if (twoPageView && pageNum + 1 <= pdfDoc.numPages) {
      renderInto(pageNum + 1, canvasRef2.current, textLayerRef2.current);
    } else if (textLayerRef2.current) {
      textLayerRef2.current.innerHTML = "";
    }

    return () => {
      cancelled = true;
      for (const t of tasks) t.cancel();
      for (const tl of textLayers) tl.cancel();
    };
  }, [pdfDoc, pageNum, pdfScale, pdfRotation, twoPageView, pdfFindQuery]);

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
    const step = twoPageView ? 2 : 1;
    const pagesToShow =
      twoPageView && pageNum + 1 <= numPages ? [pageNum, pageNum + 1] : [pageNum];

    const renderPdfPage = (
      pNo: number,
      ref: React.RefObject<HTMLCanvasElement | null>,
      tlRef: React.RefObject<HTMLDivElement | null>
    ) => {
      const strokes = pdfAnnotations[pNo] ?? [];
      const inProgress = activeStroke && activeStroke.page === pNo ? activeStroke.points : null;

      const screenToPageNorm = (sx: number, sy: number) => {
        const rot = ((pdfRotation % 360) + 360) % 360;
        if (rot === 90) return { x: sy, y: 1 - sx };
        if (rot === 180) return { x: 1 - sx, y: 1 - sy };
        if (rot === 270) return { x: 1 - sy, y: sx };
        return { x: sx, y: sy };
      };

      const pageNormToScreen = (ux: number, uy: number) => {
        const rot = ((pdfRotation % 360) + 360) % 360;
        if (rot === 90) return { x: 1 - uy, y: ux };
        if (rot === 180) return { x: 1 - ux, y: 1 - uy };
        if (rot === 270) return { x: uy, y: 1 - ux };
        return { x: ux, y: uy };
      };

      const toNorm = (e: React.MouseEvent<SVGSVGElement>) => {
        const rect = e.currentTarget.getBoundingClientRect();
        const sx = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
        const sy = Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(1, rect.height)));
        return screenToPageNorm(sx, sy);
      };

      const distToSegment = (
        px: number,
        py: number,
        ax: number,
        ay: number,
        bx: number,
        by: number
      ) => {
        const dx = bx - ax;
        const dy = by - ay;
        const lenSq = dx * dx + dy * dy;
        if (lenSq === 0) return Math.hypot(px - ax, py - ay);
        const t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / lenSq));
        return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
      };

      const eraseAtPoint = (pt: { x: number; y: number }) => {
        const threshold = 0.022;
        updateAnnotations((prev) => {
          const pageList = prev[pNo] ?? [];
          const filtered = pageList.filter((st) => {
            const pts = st.points;
            const hitRadius = st.kind === "highlight" ? threshold * 1.4 : threshold;
            for (let i = 0; i < pts.length; i++) {
              const a = pts[i];
              const b = pts[Math.min(i + 1, pts.length - 1)];
              if (distToSegment(pt.x, pt.y, a.x, a.y, b.x, b.y) <= hitRadius) {
                return false;
              }
            }
            return true;
          });
          if (filtered.length === pageList.length) return prev;
          return { ...prev, [pNo]: filtered };
        });
      };

      const ptsToPath = (pts: Array<{ x: number; y: number }>) =>
        pts
          .map((pt, i) => {
            const sp = pageNormToScreen(pt.x, pt.y);
            return `${i === 0 ? "M" : "L"} ${sp.x * 1000} ${sp.y * 1000}`;
          })
          .join(" ");

      return (
        <div key={pNo} style={{ position: "relative", display: "inline-block", flexShrink: 0 }}>
          <canvas
            ref={ref}
            style={{
              display: "block",
              borderRadius: 6,
              boxShadow: "0 12px 32px rgba(0,0,0,0.45)",
            }}
          />
          <div
            ref={tlRef}
            className="alpha-pdf-textlayer"
            style={{
              pointerEvents: pdfTool === "select" ? "auto" : "none",
              ["--scale-factor" as string]: String(pdfScale),
            } as CSSProperties}
          />
          <svg
            viewBox="0 0 1000 1000"
            preserveAspectRatio="none"
            style={{
              position: "absolute",
              inset: 0,
              width: "100%",
              height: "100%",
              cursor:
                pdfTool === "select"
                  ? "default"
                  : pdfTool === "eraser"
                    ? "cell"
                    : "crosshair",
              pointerEvents: pdfTool === "select" ? "none" : "auto",
            }}
            onMouseDown={(e) => {
              const pt = toNorm(e);
              if (pdfTool === "eraser") {
                setIsErasing(true);
                eraseAtPoint(pt);
                return;
              }
              if (pdfTool === "highlight" || pdfTool === "pen") {
                setActiveStroke({ page: pNo, points: [pt] });
              }
            }}
            onMouseMove={(e) => {
              const pt = toNorm(e);
              if (pdfTool === "eraser" && isErasing) {
                eraseAtPoint(pt);
                return;
              }
              if (!activeStroke || activeStroke.page !== pNo) return;
              setActiveStroke((prev) =>
                prev && prev.page === pNo ? { ...prev, points: [...prev.points, pt] } : prev
              );
            }}
            onMouseUp={() => {
              if (isErasing) setIsErasing(false);
              if (!activeStroke || activeStroke.page !== pNo) return;
              const kind = pdfTool === "highlight" ? "highlight" : "pen";
              const pts = activeStroke.points;
              setActiveStroke(null);
              if (pts.length < 2) return;
              updateAnnotations((prev) => ({
                ...prev,
                [pNo]: [
                  ...(prev[pNo] ?? []),
                  { id: `${Date.now()}-${Math.random()}`, kind, color: pdfColor, points: pts },
                ],
              }));
            }}
            onMouseLeave={() => {
              if (isErasing) setIsErasing(false);
            }}
          >
            {strokes.map((st) => (
              <path
                key={st.id}
                d={ptsToPath(st.points)}
                fill="none"
                stroke={st.color}
                strokeOpacity={st.kind === "highlight" ? 0.35 : 0.9}
                strokeWidth={st.kind === "highlight" ? 26 : 4}
                strokeLinecap="round"
                strokeLinejoin="round"
                style={{ pointerEvents: "none" }}
              />
            ))}
            {inProgress && inProgress.length > 1 && (
              <path
                d={ptsToPath(inProgress)}
                fill="none"
                stroke={pdfColor}
                strokeOpacity={pdfTool === "highlight" ? 0.35 : 0.9}
                strokeWidth={pdfTool === "highlight" ? 26 : 4}
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            )}
          </svg>
        </div>
      );
    };

    return (
      <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "nowrap",
            overflowX: "auto",
            padding: "6px 10px",
            borderBottom: "1px solid var(--border-hairline)",
            background: "var(--bg-elevated)",
            gap: 8,
          }}
        >
          {/* Page Controls */}
          <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={pageNum <= 1}
              onClick={() => setPageNum((p) => Math.max(1, p - step))}
            >
              Prev
            </button>
            <input
              type="number"
              min={1}
              max={numPages || 1}
              value={pageNum}
              onChange={(e) => {
                const v = Number(e.target.value);
                if (Number.isFinite(v) && v >= 1 && v <= (numPages || 1)) {
                  setPageNum(v);
                }
              }}
              className="input mono"
              style={{ width: 46, height: 28, textAlign: "center", padding: "0 4px" }}
            />
            <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              /{numPages || 1}
            </span>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={pageNum >= numPages}
              onClick={() => setPageNum((p) => Math.min(numPages, p + step))}
            >
              Next
            </button>
          </div>

          {/* Annotation Tools */}
          <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
            {(["select", "highlight", "pen", "eraser"] as const).map((tool) => (
              <button
                key={tool}
                type="button"
                className={`btn btn-sm ${pdfTool === tool ? "btn-primary" : "btn-secondary"}`}
                onClick={() => setPdfTool(tool)}
              >
                {tool === "select"
                  ? "View"
                  : tool === "highlight"
                    ? "Highlight"
                    : tool === "pen"
                      ? "Write"
                      : "Eraser"}
              </button>
            ))}
            {(pdfTool === "highlight" || pdfTool === "pen") &&
              ["#facc15", "#4ade80", "#f472b6", "#60a5fa"].map((c) => (
                <button
                  key={c}
                  type="button"
                  aria-label={`Annotation color ${c}`}
                  title={`Color ${c}`}
                  onClick={() => setPdfColor(c)}
                  style={{
                    width: 16,
                    height: 16,
                    borderRadius: "50%",
                    background: c,
                    border:
                      pdfColor === c
                        ? "2px solid var(--text-primary)"
                        : "1px solid var(--border-strong)",
                    cursor: "pointer",
                    padding: 0,
                    flexShrink: 0,
                  }}
                />
              ))}
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={undoStack.length === 0}
              onClick={handlePdfUndo}
              title="Undo (⌘Z)"
              aria-label="Undo"
            >
              Undo
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={redoStack.length === 0}
              onClick={handlePdfRedo}
              title="Redo (⇧⌘Z)"
              aria-label="Redo"
            >
              Redo
            </button>
            {(pdfAnnotations[pageNum]?.length ?? 0) > 0 && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() =>
                  updateAnnotations((prev) => {
                    const next = { ...prev };
                    delete next[pageNum];
                    return next;
                  })
                }
              >
                Clear Page
              </button>
            )}
          </div>

          {/* Layout, Rotate, Find & Zoom */}
          <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
            <button
              type="button"
              className={`btn btn-sm ${pdfFindOpen ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setPdfFindOpen((v) => !v)}
              title="Find in PDF (⌘F)"
            >
              Find
            </button>
            <button
              type="button"
              className={`btn btn-sm ${twoPageView ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setTwoPageView((v) => !v)}
              title="Toggle 1-page or 2-page spread"
            >
              {twoPageView ? "2P" : "1P"}
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setPdfRotation((r) => (r + 270) % 360)}
              title="Rotate Left 90°"
              aria-label="Rotate Left 90°"
            >
              ↺
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setPdfRotation((r) => (r + 90) % 360)}
              title="Rotate Right 90°"
              aria-label="Rotate Right 90°"
            >
              ↻
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setPdfScale((s) => Math.max(0.5, Number((s - 0.2).toFixed(2))))}
              title="Zoom Out"
              aria-label="Zoom Out"
            >
              −
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm mono"
              onClick={() => setPdfScale(1.0)}
              title="Reset zoom to 100%"
            >
              {Math.round(pdfScale * 100)}%
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setPdfScale((s) => Math.min(2.6, Number((s + 0.2).toFixed(2))))}
              title="Zoom In"
              aria-label="Zoom In"
            >
              +
            </button>
          </div>
        </div>
        {pdfFindOpen && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: 8,
              padding: "6px 12px",
              borderBottom: "1px solid var(--border-hairline)",
              background: "var(--bg-chrome-solid)",
            }}
          >
            <input
              autoFocus
              className="input"
              autoCorrect="off"
              autoCapitalize="off"
              autoComplete="off"
              spellCheck={false}
              placeholder="Find text in document…"
              value={pdfFindQuery}
              onChange={(e) => setPdfFindQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  setPdfFindOpen(false);
                } else if (e.key === "Enter" && pdfFindHits.length > 0) {
                  const dir = e.shiftKey ? -1 : 1;
                  const next = (pdfFindIdx + dir + pdfFindHits.length) % pdfFindHits.length;
                  setPdfFindIdx(next);
                  setPageNum(pdfFindHits[next].page);
                }
              }}
              style={{ width: 220, height: 28, fontSize: 12 }}
            />
            <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              {pdfFindHits.length > 0
                ? `Page ${pdfFindHits[pdfFindIdx]?.page} (${pdfFindIdx + 1}/${pdfFindHits.length} pages)`
                : pdfFindQuery.trim()
                  ? "0 matches"
                  : ""}
            </span>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={pdfFindHits.length === 0}
              onClick={() => {
                const next = (pdfFindIdx - 1 + pdfFindHits.length) % pdfFindHits.length;
                setPdfFindIdx(next);
                setPageNum(pdfFindHits[next].page);
              }}
            >
              ↑
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={pdfFindHits.length === 0}
              onClick={() => {
                const next = (pdfFindIdx + 1) % pdfFindHits.length;
                setPdfFindIdx(next);
                setPageNum(pdfFindHits[next].page);
              }}
            >
              ↓
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              style={{ marginLeft: "auto" }}
              onClick={() => {
                setPdfFindOpen(false);
                setPdfFindQuery("");
              }}
            >
              ×
            </button>
          </div>
        )}
        <div
          style={{
            flex: 1,
            overflow: "auto",
            padding: 20,
            display: "flex",
            justifyContent: "center",
            alignItems: "flex-start",
            gap: 18,
          }}
        >
          {pagesToShow.map((pNo, idx) =>
            renderPdfPage(
              pNo,
              idx === 0 ? canvasRef : canvasRef2,
              idx === 0 ? textLayerRef : textLayerRef2
            )
          )}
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
