import { useEffect, useMemo, useState } from "react";
import {
  COMMAND_DEFS,
  eventToCombo,
  findKeybindingConflicts,
  formatComboDisplay,
  getEffectiveKey,
  isMacReservedCombo,
  type CommandDef,
} from "../commands/commandRegistry";

interface Props {
  overrides: Record<string, string>;
  onChangeOverrides: (next: Record<string, string>) => void;
}

export function ShortcutEditor({ overrides, onChangeOverrides }: Props) {
  const [query, setQuery] = useState("");
  const [recordingId, setRecordingId] = useState<string | null>(null);
  const [warning, setWarning] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return COMMAND_DEFS;
    return COMMAND_DEFS.filter(
      (d) =>
        d.title.toLowerCase().includes(q) ||
        d.category.toLowerCase().includes(q) ||
        formatComboDisplay(getEffectiveKey(d, overrides)).toLowerCase().includes(q)
    );
  }, [query, overrides]);

  useEffect(() => {
    if (!recordingId) return;
    const onKey = (e: KeyboardEvent) => {
      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();
      if (e.key === "Escape") {
        setRecordingId(null);
        setWarning(null);
        return;
      }
      const combo = eventToCombo(e);
      if (!combo) return;
      if (isMacReservedCombo(combo)) {
        setWarning(`${formatComboDisplay(combo)} is reserved by macOS and cannot be assigned.`);
        return;
      }
      const conflicts = findKeybindingConflicts(recordingId, combo, overrides);
      if (conflicts.length > 0) {
        setWarning(
          `Assigned ${formatComboDisplay(combo)} — conflicts with "${conflicts.map((c) => c.title).join(", ")}".`
        );
      } else {
        setWarning(null);
      }
      onChangeOverrides({ ...overrides, [recordingId]: combo });
      setRecordingId(null);
    };
    window.addEventListener("keydown", onKey, { capture: true });
    return () => window.removeEventListener("keydown", onKey, { capture: true });
  }, [recordingId, overrides, onChangeOverrides]);

  const setKey = (def: CommandDef, value: string) => {
    const next = { ...overrides };
    if (value === def.defaultKey) {
      delete next[def.id];
    } else {
      next[def.id] = value;
    }
    onChangeOverrides(next);
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
        <input
          className="input"
          style={{ flex: 1 }}
          placeholder="Search commands or shortcuts…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={() => {
            setWarning(null);
            onChangeOverrides({});
          }}
        >
          Reset All
        </button>
      </div>

      {warning && (
        <div className="banner-amber" style={{ fontSize: 12, padding: "8px 10px" }}>
          {warning}
        </div>
      )}

      <div className="list-stack" style={{ maxHeight: 380, overflowY: "auto" }}>
        {filtered.map((def) => {
          const current = getEffectiveKey(def, overrides);
          const isModified = Object.prototype.hasOwnProperty.call(overrides, def.id);
          const isRec = recordingId === def.id;
          return (
            <div key={def.id} className="list-row" style={{ gap: 10 }}>
              <div style={{ minWidth: 0, flex: 1 }}>
                <div style={{ fontSize: 13, fontWeight: 500 }} className="truncate">
                  {def.title}
                </div>
                <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                  {def.category}
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 6 }} className="shrink-0">
                <button
                  type="button"
                  className={`btn btn-sm ${isRec ? "btn-primary" : "btn-secondary"} mono`}
                  onClick={() => {
                    setWarning(null);
                    setRecordingId(isRec ? null : def.id);
                  }}
                  title="Click and press new key combination"
                >
                  {isRec ? "Press keys…" : current ? formatComboDisplay(current) : "Unbound"}
                </button>
                {current && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => setKey(def, "")}
                    title="Clear shortcut"
                  >
                    Clear
                  </button>
                )}
                {isModified && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => setKey(def, def.defaultKey)}
                    title={`Reset to ${formatComboDisplay(def.defaultKey) || "Unbound"}`}
                  >
                    Reset
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
