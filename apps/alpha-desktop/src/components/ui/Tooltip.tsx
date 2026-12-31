import React from "react";

export interface TooltipProps {
  label: string;
  children: React.ReactElement;
}

export function Tooltip({ label, children }: TooltipProps) {
  return (
    <span className="ui-tooltip-wrap" title={label}>
      {children}
    </span>
  );
}
