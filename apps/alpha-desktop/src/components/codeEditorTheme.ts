import { css } from "@codemirror/lang-css";
import { html } from "@codemirror/lang-html";
import { javascript } from "@codemirror/lang-javascript";
import { json } from "@codemirror/lang-json";
import { markdown } from "@codemirror/lang-markdown";
import { python } from "@codemirror/lang-python";
import { rust } from "@codemirror/lang-rust";
import type { Extension } from "@codemirror/state";
import { oneDarkHighlightStyle } from "@codemirror/theme-one-dark";
import { syntaxHighlighting } from "@codemirror/language";
import { EditorView } from "@codemirror/view";

export const alphaEditorTheme = EditorView.theme(
  {
    "&": {
      height: "100%",
      backgroundColor: "transparent",
      color: "#e4e4e7",
      fontSize: "13.5px",
      fontFamily: "var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace)",
    },
    ".cm-scroller": {
      overflow: "auto",
      fontFamily: "inherit",
      lineHeight: "1.6",
    },
    ".cm-content": {
      padding: "12px 0",
      caretColor: "#818cf8",
    },
    ".cm-cursor, .cm-dropCursor": {
      borderLeftColor: "#818cf8",
      borderLeftWidth: "2px",
    },
    "&.cm-focused .cm-selectionBackground, .cm-selectionBackground, .cm-content ::selection": {
      backgroundColor: "rgba(99, 102, 241, 0.28)",
    },
    ".cm-activeLine": {
      backgroundColor: "rgba(255, 255, 255, 0.03)",
    },
    ".cm-gutters": {
      backgroundColor: "rgba(9, 9, 11, 0.45)",
      color: "#52525b",
      borderRight: "1px solid rgba(255, 255, 255, 0.06)",
      fontVariantNumeric: "tabular-nums",
      userSelect: "none",
    },
    ".cm-activeLineGutter": {
      backgroundColor: "rgba(255, 255, 255, 0.04)",
      color: "#a1a1aa",
    },
    ".cm-foldGutter .cm-gutterElement": {
      padding: "0 4px",
      cursor: "pointer",
    },
    ".cm-matchingBracket, .cm-nonmatchingBracket": {
      backgroundColor: "rgba(99, 102, 241, 0.25)",
      outline: "1px solid rgba(129, 140, 248, 0.55)",
      borderRadius: "2px",
    },
    ".cm-panels": {
      backgroundColor: "rgba(18, 19, 25, 0.96)",
      color: "#e4e4e7",
      borderTop: "1px solid rgba(255, 255, 255, 0.08)",
      borderBottom: "1px solid rgba(255, 255, 255, 0.08)",
    },
    ".cm-searchMatch": {
      backgroundColor: "rgba(245, 158, 11, 0.25)",
      outline: "1px solid rgba(245, 158, 11, 0.5)",
    },
    ".cm-searchMatch.cm-searchMatch-selected": {
      backgroundColor: "rgba(99, 102, 241, 0.4)",
    },
    ".cm-textfield": {
      backgroundColor: "rgba(255, 255, 255, 0.06)",
      border: "1px solid rgba(255, 255, 255, 0.12)",
      borderRadius: "5px",
      color: "#f4f4f5",
      padding: "3px 8px",
    },
    ".cm-button": {
      backgroundImage: "none",
      backgroundColor: "rgba(255, 255, 255, 0.07)",
      border: "1px solid rgba(255, 255, 255, 0.12)",
      borderRadius: "5px",
      color: "#f4f4f5",
      cursor: "pointer",
    },
  },
  { dark: true }
);

export const alphaEditorExtensions: Extension[] = [
  alphaEditorTheme,
  syntaxHighlighting(oneDarkHighlightStyle),
];

export function languageForFile(filePath: string): Extension[] {
  const lower = filePath.toLowerCase();
  if (lower.endsWith(".rs")) return [rust()];
  if (lower.endsWith(".ts") || lower.endsWith(".tsx")) {
    return [javascript({ typescript: true, jsx: lower.endsWith(".tsx") })];
  }
  if (lower.endsWith(".js") || lower.endsWith(".jsx") || lower.endsWith(".mjs")) {
    return [javascript({ jsx: lower.endsWith(".jsx") })];
  }
  if (lower.endsWith(".py")) return [python()];
  if (lower.endsWith(".json")) return [json()];
  if (lower.endsWith(".md") || lower.endsWith(".mdx")) return [markdown()];
  if (lower.endsWith(".css") || lower.endsWith(".scss")) return [css()];
  if (lower.endsWith(".html") || lower.endsWith(".htm") || lower.endsWith(".svg")) return [html()];
  return [];
}
