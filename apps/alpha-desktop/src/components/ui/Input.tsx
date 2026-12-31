import React from "react";

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  noAutocorrect?: boolean;
}

export const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ noAutocorrect = false, className = "", ...rest }, ref) => {
    const autocorrectProps = noAutocorrect
      ? {
          autoCorrect: "off" as const,
          autoCapitalize: "off" as const,
          autoComplete: "off" as const,
          spellCheck: false,
        }
      : {};
    return <input ref={ref} className={`input ${className}`.trim()} {...autocorrectProps} {...rest} />;
  }
);
Input.displayName = "Input";

export interface TextareaProps extends React.TextareaHTMLAttributes<HTMLTextAreaElement> {
  noAutocorrect?: boolean;
}

export const Textarea = React.forwardRef<HTMLTextAreaElement, TextareaProps>(
  ({ noAutocorrect = false, className = "", ...rest }, ref) => {
    const autocorrectProps = noAutocorrect
      ? {
          autoCorrect: "off" as const,
          autoCapitalize: "off" as const,
          autoComplete: "off" as const,
          spellCheck: false,
        }
      : {};
    return <textarea ref={ref} className={`textarea ${className}`.trim()} {...autocorrectProps} {...rest} />;
  }
);
Textarea.displayName = "Textarea";

export interface SelectProps extends React.SelectHTMLAttributes<HTMLSelectElement> {}

export const Select = React.forwardRef<HTMLSelectElement, SelectProps>(
  ({ className = "", ...rest }, ref) => {
    return <select ref={ref} className={`branch-select ${className}`.trim()} {...rest} />;
  }
);
Select.displayName = "Select";
