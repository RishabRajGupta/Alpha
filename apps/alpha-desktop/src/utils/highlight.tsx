import React from "react";

const KEYWORDS = new Set([
  "fn", "pub", "let", "mut", "const", "static", "struct", "enum", "impl", "trait",
  "type", "where", "for", "in", "while", "loop", "if", "else", "match", "return",
  "break", "continue", "use", "mod", "crate", "self", "super", "async", "await",
  "move", "ref", "as", "dyn", "unsafe", "true", "false", "None", "Some", "Ok", "Err",
  "import", "export", "from", "default", "function", "class", "extends", "interface",
  "new", "try", "catch", "finally", "throw", "switch", "case", "typeof", "void",
  "null", "undefined", "def", "elif", "except", "with", "yield", "lambda", "pass",
  "and", "or", "not", "is", "package", "func", "var", "chan", "go", "defer",
]);

type TokenKind = "plain" | "comment" | "string" | "keyword" | "type" | "number" | "func" | "attr";

const TOKEN_COLORS: Record<TokenKind, string> = {
  plain: "#e4e4e7",
  comment: "#6b7280",
  string: "#6ee7b7",
  keyword: "#c084fc",
  type: "#38bdf8",
  number: "#fbbf24",
  func: "#818cf8",
  attr: "#f472b6",
};

function tokenizeLine(line: string, hashComments: boolean): { text: string; kind: TokenKind }[] {
  const tokens: { text: string; kind: TokenKind }[] = [];
  let i = 0;

  while (i < line.length) {
    // Line comments (// or #)
    if (
      (line[i] === "/" && line[i + 1] === "/") ||
      (hashComments && line[i] === "#")
    ) {
      tokens.push({ text: line.slice(i), kind: "comment" });
      break;
    }

    // Attributes / decorators (#[...] or @...)
    if ((line[i] === "#" && line[i + 1] === "[") || line[i] === "@") {
      let j = i + 1;
      while (j < line.length && /[A-Za-z0-9_[\]():.]/.test(line[j])) j++;
      tokens.push({ text: line.slice(i, j), kind: "attr" });
      i = j;
      continue;
    }

    // Strings ("...", '...', `...`)
    if (line[i] === '"' || line[i] === "'" || line[i] === "`") {
      const quote = line[i];
      let j = i + 1;
      while (j < line.length) {
        if (line[j] === "\\") {
          j += 2;
          continue;
        }
        if (line[j] === quote) {
          j++;
          break;
        }
        j++;
      }
      tokens.push({ text: line.slice(i, j), kind: "string" });
      i = j;
      continue;
    }

    // Numbers
    if (/[0-9]/.test(line[i]) && (i === 0 || !/[A-Za-z0-9_]/.test(line[i - 1]))) {
      let j = i;
      while (j < line.length && /[0-9a-fA-FxXoObB_.]/.test(line[j])) j++;
      tokens.push({ text: line.slice(i, j), kind: "number" });
      i = j;
      continue;
    }

    // Identifiers / Keywords / Types / Function calls
    if (/[A-Za-z_]/.test(line[i])) {
      let j = i;
      while (j < line.length && /[A-Za-z0-9_!]/.test(line[j])) j++;
      const word = line.slice(i, j);
      let kind: TokenKind = "plain";
      if (KEYWORDS.has(word)) {
        kind = "keyword";
      } else if (word.endsWith("!") || /^[A-Z][A-Za-z0-9_]*$/.test(word)) {
        kind = "type";
      } else if (line[j] === "(") {
        kind = "func";
      }
      tokens.push({ text: word, kind });
      i = j;
      continue;
    }

    // Other characters (whitespace / punctuation)
    let j = i + 1;
    while (
      j < line.length &&
      !/[A-Za-z0-9_"'`/@#]/.test(line[j])
    ) {
      j++;
    }
    tokens.push({ text: line.slice(i, j), kind: "plain" });
    i = j;
  }

  return tokens;
}

export function highlightCode(text: string, filePath: string): React.ReactNode {
  const lower = filePath.toLowerCase();
  const hashComments =
    lower.endsWith(".py") ||
    lower.endsWith(".toml") ||
    lower.endsWith(".yml") ||
    lower.endsWith(".yaml") ||
    lower.endsWith(".sh") ||
    lower.endsWith("gitignore") ||
    lower.endsWith("ignore");
  const isMarkdown = lower.endsWith(".md");

  const lines = text.split("\n");
  return lines.map((line, lineIdx) => {
    if (isMarkdown && line.startsWith("#")) {
      return (
        <React.Fragment key={lineIdx}>
          <span style={{ color: "#38bdf8", fontWeight: 600 }}>{line}</span>
          {lineIdx < lines.length - 1 ? "\n" : ""}
        </React.Fragment>
      );
    }
    const toks = tokenizeLine(line, hashComments);
    return (
      <React.Fragment key={lineIdx}>
        {toks.map((t, ti) =>
          t.kind === "plain" ? (
            <React.Fragment key={ti}>{t.text}</React.Fragment>
          ) : (
            <span
              key={ti}
              style={{
                color: TOKEN_COLORS[t.kind],
                fontStyle: t.kind === "comment" ? "italic" : undefined,
              }}
            >
              {t.text}
            </span>
          )
        )}
        {lineIdx < lines.length - 1 ? "\n" : ""}
      </React.Fragment>
    );
  });
}
