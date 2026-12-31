import { useEffect, useMemo, useRef, useState } from "react";
import { FileIcon } from "./FileIcon";

export interface PaletteAction {
  id: string;
  label: string;
  category?: string;
  hint?: string;
  shortcut?: string;
  enabled?: boolean;
  fileName?: string;
  run: () => void;
}

export interface CodeSearchHit {
  path: string;
  line: number;
  column?: number;
  matchLen?: number;
  text: string;
}

export interface FileSearchHit {
  path: string;
  indices?: number[];
}

interface Props {
  open: boolean;
  initialQuery?: string;
  actions: PaletteAction[];
  files?: string[];
  onOpenFile?: (path: string, line?: number) => void;
  onSearchFiles?: (query: string, requestId: number) => Promise<FileSearchHit[]>;
  onSearchCode?: (query: string, requestId: number) => Promise<CodeSearchHit[]>;
  onClose: () => void;
}

export function CommandPalette({
  open,
  initialQuery = "",
  actions,
  files = [],
  onOpenFile,
  onSearchFiles,
  onSearchCode,
  onClose,
}: Props) {
  const [query, setQuery] = useState(initialQuery);
  const [selected, setSelected] = useState(0);
  const [codeHits, setCodeHits] = useState<CodeSearchHit[]>([]);
  const [fuzzyFileHits, setFuzzyFileHits] = useState<FileSearchHit[] | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const reqIdRef = useRef(0);

  useEffect(() => {
    if (!open) {
      setCodeHits([]);
      setFuzzyFileHits(null);
      return;
    }
    const raw = query.trim();
    const isCmdMode = raw.startsWith(">");
    const isCodeMode = raw.startsWith("%");
    const codeTerm = isCodeMode ? raw.slice(1).trim() : raw;
    const currentReqId = ++reqIdRef.current;

    if (!isCmdMode && !isCodeMode && onSearchFiles) {
      void onSearchFiles(raw, currentReqId)
        .then((hits) => {
          if (reqIdRef.current === currentReqId) setFuzzyFileHits(hits.slice(0, 50));
        })
        .catch(() => {
          if (reqIdRef.current === currentReqId) setFuzzyFileHits(null);
        });
    } else {
      setFuzzyFileHits(null);
    }

    if (!onSearchCode || isCmdMode || codeTerm.length < 2) {
      setCodeHits([]);
      return;
    }
    const t = window.setTimeout(() => {
      void onSearchCode(codeTerm, currentReqId)
        .then((hits) => {
          if (reqIdRef.current === currentReqId) setCodeHits(hits.slice(0, 100));
        })
        .catch(() => {
          if (reqIdRef.current === currentReqId) setCodeHits([]);
        });
    }, 140);
    return () => {
      window.clearTimeout(t);
    };
  }, [open, query, onSearchCode, onSearchFiles]);

  const filtered = useMemo(() => {
    const enabledOnly = actions.filter((a) => a.enabled !== false);
    const raw = query.trim();
    const lower = raw.toLowerCase();

    if (lower.startsWith(">")) {
      const cmdQ = lower.slice(1).trim();
      if (!cmdQ) return enabledOnly;
      return enabledOnly.filter(
        (a) =>
          a.label.toLowerCase().includes(cmdQ) ||
          (a.category ?? "").toLowerCase().includes(cmdQ) ||
          (a.hint ?? "").toLowerCase().includes(cmdQ)
      );
    }

    const isLockfile = (p: string) =>
      p.endsWith(".lock") ||
      p.endsWith("Cargo.lock") ||
      p.endsWith("package-lock.json") ||
      p.endsWith("yarn.lock") ||
      p.endsWith("pnpm-lock.yaml");

    const sortedCodeHits = [...codeHits].sort((a, b) => {
      const aLock = isLockfile(a.path) ? 1 : 0;
      const bLock = isLockfile(b.path) ? 1 : 0;
      return aLock - bLock;
    });

    const buildGroupedCodeActions = (hits: CodeSearchHit[], limit: number): PaletteAction[] => {
      const byFile = new Map<string, CodeSearchHit[]>();
      for (const h of hits.slice(0, limit)) {
        const list = byFile.get(h.path) ?? [];
        list.push(h);
        byFile.set(h.path, list);
      }
      const result: PaletteAction[] = [];
      for (const [filePath, fileHits] of byFile.entries()) {
        const fileName = filePath.split("/").pop() ?? filePath;
        for (const h of fileHits) {
          result.push({
            id: `code-${filePath}-${h.line}-${result.length}`,
            label: `${filePath}:${h.line}`,
            category: `Matches in ${filePath}`,
            hint: h.text.trim(),
            fileName,
            run: () => onOpenFile?.(filePath, h.line),
          });
        }
      }
      return result;
    };

    if (lower.startsWith("%")) {
      return buildGroupedCodeActions(sortedCodeHits, 50);
    }

    const fileMatches: PaletteAction[] =
      onOpenFile && fuzzyFileHits !== null
        ? fuzzyFileHits.slice(0, 12).map((f) => ({
            id: `file-${f.path}`,
            label: f.path,
            category: "Files",
            fileName: f.path.split("/").pop() ?? f.path,
            run: () => onOpenFile(f.path),
          }))
        : onOpenFile && files.length > 0
          ? files
              .filter((f) => !lower || f.toLowerCase().includes(lower))
              .slice(0, lower ? 10 : 5)
              .map((f) => ({
                id: `file-${f}`,
                label: f,
                category: "Files",
                fileName: f.split("/").pop() ?? f,
                run: () => onOpenFile(f),
              }))
          : [];

    const codeActions: PaletteAction[] =
      onOpenFile && sortedCodeHits.length > 0
        ? buildGroupedCodeActions(sortedCodeHits, 24)
        : [];

    const cmdMatches = !lower
      ? enabledOnly
      : enabledOnly.filter(
          (a) =>
            a.label.toLowerCase().includes(lower) ||
            (a.category ?? "").toLowerCase().includes(lower) ||
            (a.hint ?? "").toLowerCase().includes(lower)
        );

    return [...fileMatches, ...codeActions, ...cmdMatches];
  }, [actions, codeHits, files, fuzzyFileHits, onOpenFile, query]);

  useEffect(() => {
    if (open) {
      setQuery(initialQuery);
      setSelected(0);
      if (listRef.current) {
        listRef.current.scrollTop = 0;
      }
    }
  }, [open, initialQuery]);

  useEffect(() => {
    if (!open || !listRef.current) return;
    const item = listRef.current.querySelector(`[data-palette-idx="${selected}"]`) as HTMLElement | null;
    item?.scrollIntoView?.({ block: "nearest" });
  }, [open, selected]);

  if (!open) return null;

  let lastCategory: string | undefined;

  return (
    <div
      className="modal-backdrop"
      onClick={onClose}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.preventDefault();
          e.stopPropagation();
          onClose();
        } else if (e.key === "ArrowDown") {
          e.preventDefault();
          setSelected((prev) => (filtered.length === 0 ? 0 : (prev + 1) % filtered.length));
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          setSelected((prev) =>
            filtered.length === 0 ? 0 : (prev - 1 + filtered.length) % filtered.length
          );
        } else if (e.key === "Enter" && filtered[selected]) {
          e.preventDefault();
          filtered[selected].run();
          onClose();
        }
      }}
    >
      <div className="palette-card" style={{ background: "var(--bg-elevated)" }} onClick={(e) => e.stopPropagation()}>
        <div style={{ padding: "8px 12px", borderBottom: "1px solid var(--border-hairline)" }}>
          <input
            autoFocus
            className="input"
            placeholder="Search files, code (% text), commands (> cmd), or settings…"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelected(0);
            }}
            autoCorrect="off"
            autoCapitalize="off"
            autoComplete="off"
            spellCheck={false}
            style={{ border: "none", background: "transparent", padding: "0 4px", width: "100%" }}
          />
        </div>
        <div
          ref={listRef}
          style={{
            maxHeight: "min(420px, 65vh)",
            overflowY: "auto",
            padding: "6px 6px 14px",
            display: "flex",
            flexDirection: "column",
            gap: 2,
          }}
        >
          {filtered.length === 0 ? (
            <div className="empty-state">No matching commands</div>
          ) : (
            filtered.map((action, idx) => {
              const showCat = action.category && action.category !== lastCategory;
              lastCategory = action.category;
              return (
                <div key={action.id} style={{ display: "flex", flexDirection: "column", flexShrink: 0 }}>
                  {showCat && (
                    <div
                      style={{
                        fontSize: 11,
                        fontWeight: 600,
                        textTransform: "uppercase",
                        letterSpacing: "0.05em",
                        color: "var(--text-muted)",
                        padding: "6px 10px 2px",
                      }}
                    >
                      {action.category}
                    </div>
                  )}
                  <button
                    type="button"
                    data-palette-idx={idx}
                    onMouseEnter={() => setSelected(idx)}
                    onClick={() => {
                      action.run();
                      onClose();
                    }}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 10,
                      width: "100%",
                      height: 36,
                      minHeight: 36,
                      minWidth: 0,
                      flexShrink: 0,
                      padding: "0 10px",
                      borderRadius: "var(--radius-sm)",
                      background: idx === selected ? "var(--accent-bg)" : "transparent",
                      border:
                        idx === selected
                          ? "1px solid rgba(99, 102, 241, 0.35)"
                          : "1px solid transparent",
                      textAlign: "left",
                    }}
                  >
                    {action.fileName && <FileIcon name={action.fileName} size={16} />}
                    <span className="truncate" style={{ fontSize: 13, fontWeight: 500, color: "var(--text-primary)", flex: 1 }}>
                      {(() => {
                        const term = query.trim().replace(/^[>%]\s*/, "");
                        if (!term) return action.label;
                        const idx = action.label.toLowerCase().indexOf(term.toLowerCase());
                        if (idx < 0) return action.label;
                        return (
                          <>
                            {action.label.slice(0, idx)}
                            <mark style={{ background: "var(--accent-bg)", color: "var(--text-primary)", borderRadius: 2, padding: "0 1px" }}>
                              {action.label.slice(idx, idx + term.length)}
                            </mark>
                            {action.label.slice(idx + term.length)}
                          </>
                        );
                      })()}
                    </span>
                    {action.hint && (
                      <span className="mono truncate" style={{ fontSize: 11.5, color: "var(--text-muted)", maxWidth: 240 }}>
                        {(() => {
                          const term = query.trim().replace(/^[>%]\s*/, "");
                          if (!term) return action.hint;
                          const idx = action.hint.toLowerCase().indexOf(term.toLowerCase());
                          if (idx < 0) return action.hint;
                          return (
                            <>
                              {action.hint.slice(0, idx)}
                              <mark style={{ background: "var(--accent-bg)", color: "var(--text-primary)", borderRadius: 2, padding: "0 1px" }}>
                                {action.hint.slice(idx, idx + term.length)}
                              </mark>
                              {action.hint.slice(idx + term.length)}
                            </>
                          );
                        })()}
                      </span>
                    )}
                    {action.shortcut && (
                      <span className="kbd shrink-0" style={{ width: "auto" }}>
                        {action.shortcut}
                      </span>
                    )}
                  </button>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
