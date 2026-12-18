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
        return (
          <div key={t.id} className="toast">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <span style={{ fontWeight: 600, fontSize: 12 }}>{t.title}</span>
              <button
                type="button"
                onClick={() => onDismiss(t.id)}
                style={{ color: "var(--text-muted)", fontSize: 12 }}
                aria-label="Dismiss notification"
              >
                ✕
              </button>
            </div>
            {t.detail && (
              <div className="break-anywhere" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                {t.detail}
              </div>
            )}
            {t.code && (
              <div>
                <button
                  type="button"
                  className={`pill ${pillClass} mono`}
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
