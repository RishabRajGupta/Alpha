import React from "react";

export type ButtonVariant = "primary" | "secondary" | "ghost" | "destructive";
export type ButtonSize = "sm" | "md" | "lg";

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  tooltip?: string;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ variant = "secondary", size = "md", tooltip, className = "", type = "button", title, ...rest }, ref) => {
    const variantClass =
      variant === "primary"
        ? "btn-primary"
        : variant === "ghost"
        ? "btn-ghost"
        : variant === "destructive"
        ? "btn-destructive"
        : "btn-secondary";
    const sizeClass = size === "sm" ? "btn-sm" : size === "lg" ? "btn-lg" : "";
    return (
      <button
        ref={ref}
        type={type}
        title={tooltip ?? title}
        className={`btn ${variantClass} ${sizeClass} ${className}`.trim()}
        {...rest}
      />
    );
  }
);
Button.displayName = "Button";
