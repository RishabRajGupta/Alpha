import { snippetCompletion, type CompletionSource } from "@codemirror/autocomplete";
import { cpp } from "@codemirror/lang-cpp";
import { css } from "@codemirror/lang-css";
import { go } from "@codemirror/lang-go";
import { html } from "@codemirror/lang-html";
import { java } from "@codemirror/lang-java";
import { javascript } from "@codemirror/lang-javascript";
import { json } from "@codemirror/lang-json";
import { markdown } from "@codemirror/lang-markdown";
import { python } from "@codemirror/lang-python";
import { rust } from "@codemirror/lang-rust";
import { yaml } from "@codemirror/lang-yaml";
import { HighlightStyle, StreamLanguage, syntaxHighlighting } from "@codemirror/language";
import { shell } from "@codemirror/legacy-modes/mode/shell";
import { toml } from "@codemirror/legacy-modes/mode/toml";
import { Prec, type Extension } from "@codemirror/state";
import { EditorView } from "@codemirror/view";
import { tags as t } from "@lezer/highlight";
import type { ParsedExtensionSnippet, ParsedExtensionTheme } from "../types/alpha";

export const vsCodeLightHighlightStyle = HighlightStyle.define([
  { tag: [t.keyword, t.controlKeyword, t.moduleKeyword, t.operatorKeyword], color: "#af00db" },
  { tag: [t.definitionKeyword, t.modifier, t.self, t.null, t.bool], color: "#0000ff" },
  { tag: [t.function(t.variableName), t.function(t.propertyName), t.macroName], color: "#795e26" },
  { tag: [t.string, t.special(t.string), t.attributeValue], color: "#a31515" },
  { tag: [t.number, t.integer, t.float], color: "#098658" },
  { tag: [t.typeName, t.className, t.namespace, t.tagName], color: "#267f99" },
  { tag: [t.comment, t.lineComment, t.blockComment, t.docComment], color: "#008000", fontStyle: "italic" },
  { tag: [t.variableName, t.propertyName, t.attributeName], color: "#001080" },
  { tag: [t.operator, t.punctuation, t.bracket, t.paren, t.brace], color: "#334155" },
  { tag: [t.regexp, t.escape], color: "#811f3f" },
  { tag: t.heading, color: "#0000ff", fontWeight: "bold" },
  { tag: t.link, color: "#006ab1", textDecoration: "underline" },
  { tag: t.invalid, color: "#cd3131" },
]);

export function buildAlphaSyntaxHighlight(themeMode: "dark" | "light" | "midnight" = "dark"): Extension {
  return Prec.highest(
    syntaxHighlighting(themeMode === "light" ? vsCodeLightHighlightStyle : vsCodeDarkPlusHighlightStyle)
  );
}

const LEZER_TAG_MAP: Record<string, typeof t.keyword> = {
  comment: t.comment,
  string: t.string,
  number: t.number,
  bool: t.bool,
  operatorKeyword: t.operatorKeyword,
  controlKeyword: t.controlKeyword,
  keyword: t.keyword,
  function: t.function(t.variableName) as unknown as typeof t.keyword,
  typeName: t.typeName,
  tagName: t.tagName,
  attributeName: t.attributeName,
  variableName: t.variableName,
  heading: t.heading,
  invalid: t.invalid,
};

export function buildExtensionEditorTheme(
  extTheme: ParsedExtensionTheme,
  fontSizePx: number,
  fontFamily: "sf-mono" | "menlo" | "jetbrains" = "sf-mono",
  lineHeight = 1.5
): Extension[] {
  const isLight = extTheme.appearance === "light";
  const bg =
    extTheme.colors["editor.background"] ?? (isLight ? "#ffffff" : "#1f1f1f");
  const fg =
    extTheme.colors["editor.foreground"] ?? (isLight ? "#111827" : "#cccccc");
  const gutterBg = extTheme.colors["editorGutter.background"] ?? bg;
  const gutterFg =
    extTheme.colors["editorLineNumber.foreground"] ?? (isLight ? "#6b7280" : "#858585");
  const activeBg =
    extTheme.colors["editor.lineHighlightBackground"] ??
    (isLight ? "rgba(15, 23, 42, 0.05)" : "rgba(255, 255, 255, 0.05)");
  const selectionBg =
    extTheme.colors["editor.selectionBackground"] ?? "rgba(99, 102, 241, 0.28)";
  const caret = extTheme.colors["editorCursor.foreground"] ?? "#818cf8";

  const viewTheme = EditorView.theme(
    {
      "&": {
        height: "100%",
        backgroundColor: bg,
        color: fg,
        fontSize: `${fontSizePx}px`,
        fontWeight: "400",
        fontFamily:
          fontFamily === "menlo"
            ? "Menlo, 'SF Mono', ui-monospace, monospace"
            : fontFamily === "jetbrains"
              ? "'JetBrains Mono', Menlo, 'SF Mono', ui-monospace, monospace"
              : "'SF Mono', Menlo, ui-monospace, monospace",
      },
      ".cm-scroller": {
        overflow: "auto",
        fontFamily: "inherit",
        lineHeight: String(lineHeight),
        scrollPaddingTop: "12px",
      },
      ".cm-content": {
        padding: "12px 0 32px",
        caretColor: caret,
      },
      ".cm-line": {
        scrollMarginTop: "12px",
      },
      ".cm-gutters": {
        backgroundColor: gutterBg,
        color: gutterFg,
        borderRight: isLight
          ? "1px solid rgba(15, 23, 42, 0.08)"
          : "1px solid rgba(255, 255, 255, 0.06)",
        paddingRight: "6px",
      },
      ".cm-activeLine": { backgroundColor: activeBg },
      ".cm-activeLineGutter": { backgroundColor: activeBg, color: fg },
      ".cm-cursor, .cm-dropCursor": { borderLeftColor: caret },
      "&.cm-focused .cm-selectionBackground, .cm-selectionBackground, .cm-content ::selection": {
        backgroundColor: selectionBg,
      },
    },
    { dark: !isLight }
  );

  const specs = extTheme.tokenRules.flatMap((rule) => {
    const mapped = rule.tags.map((name) => LEZER_TAG_MAP[name]).filter(Boolean);
    if (mapped.length === 0) return [];
    const style: Record<string, string> = {};
    if (rule.color) style.color = rule.color;
    if (rule.fontStyle?.includes("italic")) style.fontStyle = "italic";
    if (rule.fontStyle?.includes("bold")) style.fontWeight = "bold";
    return [{ tag: mapped, ...style }];
  });

  if (specs.length === 0) {
    return [viewTheme, buildAlphaSyntaxHighlight(isLight ? "light" : "dark")];
  }
  return [viewTheme, Prec.highest(syntaxHighlighting(HighlightStyle.define(specs)))];
}

export function buildExtensionSnippetCompletion(
  snippets: ParsedExtensionSnippet[]
): CompletionSource | null {
  if (snippets.length === 0) return null;
  const completions = snippets.map((s) =>
    snippetCompletion(s.template, {
      label: s.prefix,
      detail: s.name,
      info: s.description || undefined,
      type: "snippet",
    })
  );
  return (context) => {
    const word = context.matchBefore(/[\w$-]*/);
    if (!word || (word.from === word.to && !context.explicit)) return null;
    return {
      from: word.from,
      options: completions,
    };
  };
}

export const vsCodeDarkPlusHighlightStyle = HighlightStyle.define([
  { tag: [t.keyword, t.controlKeyword, t.moduleKeyword, t.operatorKeyword], color: "#c586c0" },
  { tag: [t.definitionKeyword, t.modifier, t.self, t.null, t.bool], color: "#569cd6" },
  { tag: [t.function(t.variableName), t.function(t.propertyName), t.macroName], color: "#dcdcaa" },
  { tag: [t.string, t.special(t.string), t.attributeValue], color: "#ce9178" },
  { tag: [t.number, t.integer, t.float], color: "#b5cea8" },
  { tag: [t.typeName, t.className, t.namespace, t.tagName], color: "#4ec9b0" },
  { tag: [t.comment, t.lineComment, t.blockComment, t.docComment], color: "#6a9955", fontStyle: "italic" },
  { tag: [t.variableName, t.propertyName, t.attributeName], color: "#9cdcfe" },
  { tag: [t.operator, t.punctuation, t.bracket, t.paren, t.brace], color: "#d4d4d4" },
  { tag: [t.regexp, t.escape], color: "#d16969" },
  { tag: t.heading, color: "#569cd6", fontWeight: "bold" },
  { tag: t.link, color: "#4fc1ff", textDecoration: "underline" },
  { tag: t.invalid, color: "#f44747" },
]);

const EDITOR_FONTS: Record<"sf-mono" | "menlo" | "jetbrains", string> = {
  "sf-mono": "'SF Mono', Menlo, ui-monospace, monospace",
  menlo: "Menlo, 'SF Mono', ui-monospace, monospace",
  jetbrains: "'JetBrains Mono', Menlo, 'SF Mono', ui-monospace, monospace",
};

export function buildAlphaEditorTheme(
  fontSizePx: number,
  fontFamily: "sf-mono" | "menlo" | "jetbrains" = "sf-mono",
  lineHeight = 1.5,
  themeMode: "dark" | "light" | "midnight" = "dark"
): Extension {
  const isLight = themeMode === "light";
  const bg = isLight ? "#ffffff" : themeMode === "midnight" ? "#0d0e14" : "#1f1f1f";
  const fg = isLight ? "#111827" : "#cccccc";
  const gutterFg = isLight ? "#6b7280" : "#858585";
  const activeBg = isLight ? "rgba(15, 23, 42, 0.04)" : "rgba(255, 255, 255, 0.04)";
  const caretColor = isLight ? "#111827" : "#ffffff";

  return EditorView.theme(
    {
      "&": {
        height: "100%",
        backgroundColor: bg,
        color: fg,
        fontSize: `${fontSizePx}px`,
        fontWeight: "400",
        fontFamily: EDITOR_FONTS[fontFamily] ?? EDITOR_FONTS["sf-mono"],
      },
      ".cm-scroller": {
        overflow: "auto",
        fontFamily: "inherit",
        lineHeight: String(lineHeight),
        scrollPaddingTop: "12px",
      },
      ".cm-gutters": {
        backgroundColor: bg,
        color: gutterFg,
        borderRight: isLight ? "1px solid rgba(15, 23, 42, 0.08)" : "1px solid rgba(255, 255, 255, 0.06)",
        paddingRight: "6px",
      },
      ".cm-activeLine": {
        backgroundColor: activeBg,
      },
      ".cm-activeLineGutter": {
        backgroundColor: activeBg,
        color: fg,
      },
      ".cm-cursor, .cm-dropCursor": {
        borderLeftColor: caretColor,
      },
      ".cm-content": {
        padding: "12px 0 32px",
        caretColor: caretColor,
      },
      ".cm-line": {
        scrollMarginTop: "12px",
      },
      "&.cm-focused .cm-selectionBackground, .cm-selectionBackground, .cm-content ::selection": {
        backgroundColor: "rgba(99, 102, 241, 0.28)",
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
}

export const alphaSyntaxHighlightExtension: Extension = Prec.highest(
  syntaxHighlighting(vsCodeDarkPlusHighlightStyle)
);

export function languageInfoForFile(filePath: string): { label: string; extensions: Extension[] } {
  const lower = filePath.toLowerCase();
  if (lower.endsWith(".rs")) return { label: "Rust", extensions: [rust()] };
  if (
    lower.endsWith(".c") ||
    lower.endsWith(".h") ||
    lower.endsWith(".cc") ||
    lower.endsWith(".cpp") ||
    lower.endsWith(".cxx") ||
    lower.endsWith(".hpp") ||
    lower.endsWith(".hxx")
  ) {
    return { label: "C/C++", extensions: [cpp()] };
  }
  if (lower.endsWith(".go")) return { label: "Go", extensions: [go()] };
  if (lower.endsWith(".java")) return { label: "Java", extensions: [java()] };
  if (lower.endsWith(".toml")) {
    return { label: "TOML", extensions: [StreamLanguage.define(toml)] };
  }
  if (lower.endsWith(".yml") || lower.endsWith(".yaml")) {
    return { label: "YAML", extensions: [yaml()] };
  }
  if (
    lower.endsWith(".sh") ||
    lower.endsWith(".bash") ||
    lower.endsWith(".zsh") ||
    lower.endsWith(".env")
  ) {
    return { label: "Shell", extensions: [StreamLanguage.define(shell)] };
  }
  if (lower.endsWith(".ts") || lower.endsWith(".tsx")) {
    return {
      label: lower.endsWith(".tsx") ? "TypeScript JSX" : "TypeScript",
      extensions: [javascript({ typescript: true, jsx: lower.endsWith(".tsx") })],
    };
  }
  if (lower.endsWith(".js") || lower.endsWith(".jsx") || lower.endsWith(".mjs")) {
    return {
      label: lower.endsWith(".jsx") ? "JavaScript JSX" : "JavaScript",
      extensions: [javascript({ jsx: lower.endsWith(".jsx") })],
    };
  }
  if (lower.endsWith(".py")) return { label: "Python", extensions: [python()] };
  if (lower.endsWith(".json")) return { label: "JSON", extensions: [json()] };
  if (lower.endsWith(".md") || lower.endsWith(".mdx")) {
    return { label: "Markdown", extensions: [markdown()] };
  }
  if (lower.endsWith(".css") || lower.endsWith(".scss")) {
    return { label: "CSS", extensions: [css()] };
  }
  if (lower.endsWith(".html") || lower.endsWith(".htm") || lower.endsWith(".svg")) {
    return { label: "HTML", extensions: [html()] };
  }
  return { label: "Plain Text", extensions: [] };
}

export function languageForFile(filePath: string): Extension[] {
  return languageInfoForFile(filePath).extensions;
}
