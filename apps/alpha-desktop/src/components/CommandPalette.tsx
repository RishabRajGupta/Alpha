import { useEffect, useMemo, useRef, useState } from "react";

export interface PaletteAction {
  id: string;
  label: string;
  hint?: string;
  shortcut?: string;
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
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) => a.label.toLowerCase().includes(q) || (a.hint ?? "").toLowerCase().includes(q)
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
    const item = listRef.current.children[selected] as HTMLElement | undefined;
    item?.scrollIntoView({ block: "nearest" });
  }, [open, selected]);

  useEffect(() => {
    if (!open) return;
    const onCaptureKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onCaptureKey, { capture: true });
    return () => window.removeEventListener("keydown", onCaptureKey, { capture: true });
  }, [open, onClose]);

  if (!open) return null;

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
      <div className="palette-card" onClick={(e) => e.stopPropagation()}>
        <div style={{ padding: "12px 14px", borderBottom: "1px solid var(--border-hairline)" }}>
          <input
            autoFocus
            className="input"
            placeholder="Type a command (Files, Code, Backups, Sync, Branch, Audit)..."
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelected(0);
            }}
            style={{ border: "none", background: "transparent", padding: "2px 4px", width: "100%" }}
          />
        </div>
        <div
          ref={listRef}
          style={{ maxHeight: 360, overflowY: "auto", padding: 8 }}
          className="list-stack"
        >
          {filtered.length === 0 ? (
            <div className="empty-state">No matching commands</div>
          ) : (
            filtered.map((action, idx) => (
              <button
                key={action.id}
                type="button"
                onMouseEnter={() => setSelected(idx)}
                onClick={() => {
                  action.run();
                  onClose();
                }}
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 12,
                  width: "100%",
                  minWidth: 0,
                  flexShrink: 0,
                  padding: "9px 12px",
                  borderRadius: "var(--radius-sm)",
                  background: idx === selected ? "var(--accent-bg)" : "transparent",
                  border:
                    idx === selected
                      ? "1px solid rgba(99, 102, 241, 0.35)"
                      : "1px solid transparent",
                  textAlign: "left",
                }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="truncate" style={{ fontWeight: 500, color: "var(--text-primary)" }}>
                    {action.label}
                  </div>
                  {action.hint && (
                    <div className="truncate" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                      {action.hint}
                    </div>
                  )}
                </div>
                {action.shortcut && <span className="kbd shrink-0">{action.shortcut}</span>}
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
