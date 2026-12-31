import type { ReactNode } from "react";

export interface TabOption<T extends string> {
  id: T;
  label: ReactNode;
  disabled?: boolean;
}

export interface TabsProps<T extends string> {
  value: T;
  options: Array<TabOption<T>>;
  onChange: (value: T) => void;
  "aria-label"?: string;
}

export function Tabs<T extends string>({
  value,
  options,
  onChange,
  "aria-label": ariaLabel = "Tabs",
}: TabsProps<T>) {
  return (
    <div className="ui-tabs" role="tablist" aria-label={ariaLabel}>
      {options.map((opt) => {
        const active = opt.id === value;
        return (
          <button
            key={opt.id}
            type="button"
            role="tab"
            aria-selected={active}
            disabled={opt.disabled}
            onClick={() => onChange(opt.id)}
            className={`ui-tab ${active ? "is-active" : ""}`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
