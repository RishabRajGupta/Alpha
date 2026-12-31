import React from "react";

export interface PanelProps extends Omit<React.HTMLAttributes<HTMLDivElement>, "title"> {
  title?: React.ReactNode;
  subtitle?: React.ReactNode;
  actions?: React.ReactNode;
}

export function Panel({ title, subtitle, actions, children, className = "", ...rest }: PanelProps) {
  return (
    <section className={`ui-panel ${className}`.trim()} {...rest}>
      {(title || subtitle || actions) && (
        <div className="ui-panel-header">
          <div className="ui-panel-heading">
            {title && <h3 className="ui-panel-title">{title}</h3>}
            {subtitle && <p className="ui-panel-subtitle">{subtitle}</p>}
          </div>
          {actions && <div className="ui-panel-actions">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}
