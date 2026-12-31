import React from "react";

export interface EmptyStateProps {
  icon?: React.ReactNode;
  title: string;
  description?: string;
  action?: React.ReactNode;
  variant?: "empty" | "loading" | "error";
  className?: string;
}

export function EmptyState({
  icon,
  title,
  description,
  action,
  variant = "empty",
  className = "",
}: EmptyStateProps) {
  return (
    <div
      className={`ui-empty-state ui-empty-state-${variant} ${className}`.trim()}
      role={variant === "error" ? "alert" : "status"}
    >
      {icon && <div className="ui-empty-state-icon">{icon}</div>}
      <div className="ui-empty-state-title">{title}</div>
      {description && <div className="ui-empty-state-desc">{description}</div>}
      {action && <div className="ui-empty-state-action">{action}</div>}
    </div>
  );
}
