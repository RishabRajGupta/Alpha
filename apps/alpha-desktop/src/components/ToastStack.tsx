import type { ToastMessage } from "../types/alpha";

interface Props {
  toasts: ToastMessage[];
  onDismiss: (id: string) => void;
  onCopyCode: (code: string) => void;
}

export function ToastStack({ toasts, onDismiss, onCopyCode }: Props) {
  if (toasts.length === 0) return null;
  return (
    <div className="toast-stack" aria-live="polite">
      {toasts.map((t) => {
        const pillClass =
          t.kind === "success"
            ? "pill-emerald"
            : t.kind === "warning"
            ? "pill-amber"
            : "pill-rose";
        const toastKindClass =
          t.kind === "success"
            ? "toast-success"
            : t.kind === "warning"
            ? "toast-warning"
            : "toast-error";
        return (
          <div key={t.id} className={`toast ${toastKindClass}`}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
              <span style={{ fontWeight: 600, fontSize: 13, color: "#ffffff" }}>{t.title}</span>
              <button
                type="button"
                onClick={() => onDismiss(t.id)}
                style={{ color: "var(--text-secondary)", fontSize: 13, padding: "2px 4px" }}
                aria-label="Dismiss notification"
              >
                ✕
              </button>
            </div>
            {t.detail && (
              <div className="break-anywhere" style={{ fontSize: 12.5, color: "#e4e4e7", lineHeight: 1.45 }}>
                {t.detail}
              </div>
            )}
            {t.code && (
              <div style={{ marginTop: 2 }}>
                <button
                  type="button"
                  className={`pill ${pillClass} mono`}
                  style={{ fontSize: 11.5 }}
                  onClick={() => onCopyCode(t.code!)}
                  title="Copy error code"
                >
                  {t.code} · Copy
                </button>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
