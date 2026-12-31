import { useEffect, useMemo, useRef, useState } from "react";
import { Button } from "./ui";

export type LivePreviewKind = "markdown" | "html" | "css";

export function livePreviewKindForPath(relPath: string | null | undefined): LivePreviewKind | null {
  if (!relPath) return null;
  const ext = relPath.split(".").pop()?.toLowerCase() ?? "";
  if (ext === "md" || ext === "mdx") return "markdown";
  if (ext === "html" || ext === "htm") return "html";
  if (ext === "css") return "css";
  return null;
}

const IFRAME_CHILD_CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:;";

function buildIsolatedHtmlDoc(rawHtml: string, themeMode: "dark" | "light" | "midnight"): string {
  const bg = themeMode === "light" ? "#ffffff" : "#14151a";
  const fg = themeMode === "light" ? "#111827" : "#e4e4e7";
  const metaTag = `<meta http-equiv="Content-Security-Policy" content="${IFRAME_CHILD_CSP}">`;
  const baseStyle = `<style>html,body{margin:0;padding:16px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:${bg};color:${fg};line-height:1.55;}</style>`;
  const scrollBridge = `<script>(function(){var key=0;window.addEventListener('scroll',function(){try{window.parent.postMessage({type:'alpha-preview-scroll',y:window.scrollY},'*');}catch(_){}});window.addEventListener('message',function(e){if(e.data&&e.data.type==='alpha-preview-restore'&&typeof e.data.y==='number'){window.scrollTo(0,e.data.y);}});})();</script>`;

  if (/<head[\s>]/i.test(rawHtml)) {
    return rawHtml.replace(/<head([\s>])/i, `<head$1${metaTag}${baseStyle}`) + scrollBridge;
  }
  return `<!doctype html><html><head>${metaTag}${baseStyle}</head><body>${rawHtml}${scrollBridge}</body></html>`;
}

function buildIsolatedCssDoc(rawCss: string, themeMode: "dark" | "light" | "midnight"): string {
  const bg = themeMode === "light" ? "#f8fafc" : "#14151a";
  const fg = themeMode === "light" ? "#0f172a" : "#e4e4e7";
  const metaTag = `<meta http-equiv="Content-Security-Policy" content="${IFRAME_CHILD_CSP}">`;
  const scrollBridge = `<script>(function(){window.addEventListener('scroll',function(){try{window.parent.postMessage({type:'alpha-preview-scroll',y:window.scrollY},'*');}catch(_){}});window.addEventListener('message',function(e){if(e.data&&e.data.type==='alpha-preview-restore'&&typeof e.data.y==='number'){window.scrollTo(0,e.data.y);}});})();</script>`;
  return `<!doctype html><html><head>${metaTag}<style>
html,body{margin:0;padding:18px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:${bg};color:${fg};}
.specimen-grid{display:grid;gap:14px;max-width:640px;}
.card{padding:14px 16px;border:1px solid rgba(128,128,140,0.28);border-radius:10px;}
button,.btn{padding:6px 12px;border-radius:6px;border:1px solid rgba(128,128,140,0.35);background:transparent;color:inherit;cursor:pointer;}
</style><style>${rawCss}</style></head><body>
<div class="specimen-grid">
  <header class="card"><h1>Heading One</h1><h2>Heading Two</h2><p>Paragraph text with <a href="#specimen">sample link</a> and <code>inline code</code>.</p></header>
  <section class="card"><button type="button" class="btn btn-primary">Primary Button</button> <input type="text" value="Sample input" aria-label="Sample input" /></section>
  <section class="card"><ul><li>First list item</li><li>Second list item</li></ul></section>
</div>
${scrollBridge}
</body></html>`;
}

function renderInlineMarkdown(text: string): Array<{ kind: "text" | "code" | "strong" | "em"; value: string }> {
  const parts: Array<{ kind: "text" | "code" | "strong" | "em"; value: string }> = [];
  const pattern = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*)/g;
  let last = 0;
  for (const match of text.matchAll(pattern)) {
    const idx = match.index ?? 0;
    if (idx > last) {
      parts.push({ kind: "text", value: text.slice(last, idx) });
    }
    const token = match[0];
    if (token.startsWith("`") && token.endsWith("`")) {
      parts.push({ kind: "code", value: token.slice(1, -1) });
    } else if (token.startsWith("**") && token.endsWith("**")) {
      parts.push({ kind: "strong", value: token.slice(2, -2) });
    } else if (token.startsWith("*") && token.endsWith("*")) {
      parts.push({ kind: "em", value: token.slice(1, -1) });
    }
    last = idx + token.length;
  }
  if (last < text.length) {
    parts.push({ kind: "text", value: text.slice(last) });
  }
  return parts;
}

function MarkdownPreview({ source }: { source: string }) {
  const blocks = useMemo(() => {
    const lines = source.split(/\r?\n/);
    const out: Array<{ kind: "h1" | "h2" | "h3" | "code" | "quote" | "li" | "hr" | "p"; text: string }> = [];
    let inCode = false;
    let codeBuf: string[] = [];
    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed.startsWith("```")) {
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
      if (/^---+$/.test(trimmed) || /^\*\*\*+$/.test(trimmed)) {
        out.push({ kind: "hr", text: "" });
      } else if (line.startsWith("### ")) {
        out.push({ kind: "h3", text: line.slice(4) });
      } else if (line.startsWith("## ")) {
        out.push({ kind: "h2", text: line.slice(3) });
      } else if (line.startsWith("# ")) {
        out.push({ kind: "h1", text: line.slice(2) });
      } else if (trimmed.startsWith("> ")) {
        out.push({ kind: "quote", text: trimmed.slice(2) });
      } else if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
        out.push({ kind: "li", text: trimmed.slice(2) });
      } else {
        out.push({ kind: "p", text: line });
      }
    }
    if (codeBuf.length > 0) {
      out.push({ kind: "code", text: codeBuf.join("\n") });
    }
    return out;
  }, [source]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10, padding: "18px 20px", lineHeight: 1.65, fontSize: 13.5 }}>
      {blocks.map((b, idx) => {
        if (b.kind === "hr") {
          return <hr key={idx} style={{ border: "none", borderTop: "1px solid var(--border-hairline)", margin: "6px 0" }} />;
        }
        if (b.kind === "h1") {
          return <h1 key={idx} style={{ fontSize: 20, fontWeight: 700, margin: "10px 0 4px", color: "var(--text-primary)" }}>{b.text}</h1>;
        }
        if (b.kind === "h2") {
          return <h2 key={idx} style={{ fontSize: 16.5, fontWeight: 600, margin: "8px 0 2px", color: "var(--text-primary)" }}>{b.text}</h2>;
        }
        if (b.kind === "h3") {
          return <h3 key={idx} style={{ fontSize: 14.5, fontWeight: 600, margin: "6px 0 2px", color: "var(--text-primary)" }}>{b.text}</h3>;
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
                fontSize: 12,
                margin: 0,
              }}
            >
              {b.text}
            </pre>
          );
        }
        if (b.kind === "quote") {
          return (
            <blockquote
              key={idx}
              style={{
                margin: 0,
                padding: "4px 12px",
                borderLeft: "2px solid var(--accent)",
                color: "var(--text-secondary)",
              }}
            >
              {b.text}
            </blockquote>
          );
        }
        const inline = renderInlineMarkdown(b.text).map((tok, i) => {
          if (tok.kind === "code") {
            return (
              <code
                key={i}
                className="mono"
                style={{
                  background: "var(--bg-elevated)",
                  padding: "1px 5px",
                  borderRadius: 4,
                  fontSize: "0.92em",
                }}
              >
                {tok.value}
              </code>
            );
          }
          if (tok.kind === "strong") return <strong key={i}>{tok.value}</strong>;
          if (tok.kind === "em") return <em key={i}>{tok.value}</em>;
          return <span key={i}>{tok.value}</span>;
        });

        if (b.kind === "li") {
          return <div key={idx} style={{ paddingLeft: 16, color: "var(--text-secondary)" }}>• {inline}</div>;
        }
        if (!b.text.trim()) return <div key={idx} style={{ height: 4 }} />;
        return <p key={idx} style={{ margin: 0, color: "var(--text-secondary)" }}>{inline}</p>;
      })}
    </div>
  );
}

interface Props {
  relPath: string | null;
  source: string;
  themeMode?: "dark" | "light" | "midnight";
  onClose: () => void;
}

export function LivePreviewPane({ relPath, source, themeMode = "dark", onClose }: Props) {
  const kind = livePreviewKindForPath(relPath);
  const [debouncedSource, setDebouncedSource] = useState(source);
  const [refreshCount, setRefreshCount] = useState(0);
  const mdScrollRef = useRef<HTMLDivElement>(null);
  const iframeRef = useRef<HTMLIFrameElement>(null);
  const savedScrollYRef = useRef<Record<string, number>>({});

  useEffect(() => {
    setDebouncedSource(source);
  }, [relPath]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSource(source);
    }, 300);
    return () => window.clearTimeout(timer);
  }, [source]);

  useEffect(() => {
    const onMsg = (ev: MessageEvent) => {
      if (!iframeRef.current || ev.source !== iframeRef.current.contentWindow) return;
      const data = ev.data as { type?: string; y?: number } | null;
      if (data?.type === "alpha-preview-scroll" && typeof data.y === "number" && relPath) {
        savedScrollYRef.current[relPath] = data.y;
      }
    };
    window.addEventListener("message", onMsg);
    return () => window.removeEventListener("message", onMsg);
  }, [relPath]);

  const srcDoc = useMemo(() => {
    if (kind === "html") return buildIsolatedHtmlDoc(debouncedSource, themeMode);
    if (kind === "css") return buildIsolatedCssDoc(debouncedSource, themeMode);
    return "";
  }, [kind, debouncedSource, themeMode, refreshCount]);

  return (
    <section
      aria-label="Live Preview"
      style={{
        flex: "0 0 46%",
        minWidth: 260,
        minHeight: 0,
        display: "flex",
        flexDirection: "column",
        borderLeft: "1px solid var(--border-hairline)",
        background: "var(--bg-canvas)",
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
          background: "var(--bg-chrome-solid)",
          userSelect: "none",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
          <span style={{ fontSize: 12, fontWeight: 600, color: "var(--text-primary)" }}>
            Live Preview
          </span>
          {kind && (
            <span className="pill mono" style={{ fontSize: 10.5, padding: "1px 6px" }}>
              {kind.toUpperCase()}
            </span>
          )}
          {(kind === "html" || kind === "css") && (
            <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
              Sandboxed
            </span>
          )}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
          <Button
            size="sm"
            variant="ghost"
            disabled={!kind}
            onClick={() => {
              setDebouncedSource(source);
              setRefreshCount((c) => c + 1);
            }}
            tooltip="Refresh Live Preview"
          >
            Refresh
          </Button>
          <Button size="sm" variant="ghost" onClick={onClose} aria-label="Close Live Preview" tooltip="Close Split Preview">
            ×
          </Button>
        </div>
      </div>

      {!relPath ? (
        <div className="empty-state" style={{ margin: 20 }}>
          <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>No file open</div>
          <div style={{ fontSize: 12.5 }}>Open a Markdown, HTML, or CSS file to inspect live output.</div>
        </div>
      ) : !kind ? (
        <div className="empty-state" style={{ margin: 20 }}>
          <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>Preview unavailable for this file type</div>
          <div style={{ fontSize: 12.5 }}>
            Live Preview supports Markdown (<span className="mono">.md</span>, <span className="mono">.mdx</span>), HTML (<span className="mono">.html</span>), and CSS (<span className="mono">.css</span>).
          </div>
        </div>
      ) : kind === "markdown" ? (
        <div
          ref={mdScrollRef}
          style={{ flex: 1, minHeight: 0, overflowY: "auto" }}
          onScroll={() => {
            if (mdScrollRef.current && relPath) {
              savedScrollYRef.current[relPath] = mdScrollRef.current.scrollTop;
            }
          }}
        >
          <MarkdownPreview source={debouncedSource} />
        </div>
      ) : (
        <iframe
          ref={iframeRef}
          key={`${relPath}-${refreshCount}`}
          title={`Live preview for ${relPath}`}
          sandbox="allow-scripts"
          srcDoc={srcDoc}
          onLoad={() => {
            const y = relPath ? savedScrollYRef.current[relPath] : undefined;
            if (typeof y === "number" && y > 0) {
              iframeRef.current?.contentWindow?.postMessage(
                { type: "alpha-preview-restore", y },
                "*"
              );
            }
          }}
          style={{
            flex: 1,
            width: "100%",
            height: "100%",
            border: "none",
            background: "transparent",
          }}
        />
      )}
    </section>
  );
}
