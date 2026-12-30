import { useEffect, useMemo, useRef, useState } from "react";

export interface PaletteAction {
  id: string;
  label: string;
  category?: string;
  hint?: string;
  shortcut?: string;
  enabled?: boolean;
  run: () => void;
}

interface Props {
  open: boolean;
  actions: PaletteAction[];
  onClose: () => void;
}

export function CommandPalette({ open, actions, onClose }: Props) {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);
  const listRef = useRef<HTMLDivElement>(null);

  const filtered = useMemo(() => {
    const enabledOnly = actions.filter((a) => a.enabled !== false);
    const q = query.trim().toLowerCase();
    if (!q) return enabledOnly;
    return enabledOnly.filter(
      (a) =>
        a.label.toLowerCase().includes(q) ||
        (a.category ?? "").toLowerCase().includes(q) ||
        (a.hint ?? "").toLowerCase().includes(q)
    );
  }, [actions, query]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setSelected(0);
      if (listRef.current) {
        listRef.current.scrollTop = 0;
      }
    }
  }, [open]);

  useEffect(() => {
    if (!open || !listRef.current) return;
    const item = listRef.current.querySelector(`[data-palette-idx="${selected}"]`) as HTMLElement | null;
    item?.scrollIntoView({ block: "nearest" });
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
            placeholder="Type a command…"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelected(0);
            }}
            style={{ border: "none", background: "transparent", padding: "0 4px", width: "100%" }}
          />
        </div>
        <div
          ref={listRef}
          style={{
            maxHeight: "min(420px, 65vh)",
            overflowY: "auto",
            padding: "6px 6px 10px",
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
                    <span className="truncate" style={{ fontSize: 13, fontWeight: 500, color: "var(--text-primary)", flex: 1 }}>
                      {action.label}
                    </span>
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
