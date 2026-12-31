import React from "react";

export interface ToolbarProps extends React.HTMLAttributes<HTMLDivElement> {
  left?: React.ReactNode;
  right?: React.ReactNode;
}

export function Toolbar({ left, right, children, className = "", ...rest }: ToolbarProps) {
  return (
    <div className={`ui-toolbar ${className}`.trim()} {...rest}>
      {left ? <div className="ui-toolbar-group">{left}</div> : null}
      {children}
      {right ? <div className="ui-toolbar-group">{right}</div> : null}
    </div>
  );
}
