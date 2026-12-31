interface Props {
  name: string;
  isDir?: boolean;
  isOpen?: boolean;
  size?: number;
}

export function FileIcon({ name, isDir = false, isOpen = false, size = 15 }: Props) {
  const lower = name.toLowerCase();

  if (isDir) {
    return (
      <svg width={size} height={size} viewBox="0 0 16 16" fill="none" style={{ flexShrink: 0 }}>
        {isOpen ? (
          <path
            d="M1.5 4.2A1.2 1.2 0 0 1 2.7 3h3.2l1.2 1.3h6.2a1.2 1.2 0 0 1 1.2 1.2v.7H3.1L1.5 12V4.2Zm1.4 2.8h11.6l-1.3 5.5a1 1 0 0 1-1 .8H2.4a.8.8 0 0 1-.8-.9L2.9 7Z"
            fill="#dcb67a"
          />
        ) : (
          <path
            d="M1.5 4.2A1.2 1.2 0 0 1 2.7 3h3.2l1.2 1.3h6.2a1.2 1.2 0 0 1 1.2 1.2v6.3a1.2 1.2 0 0 1-1.2 1.2H2.7a1.2 1.2 0 0 1-1.2-1.2V4.2Z"
            fill="#dcb67a"
          />
        )}
      </svg>
    );
  }

  let color = "#9d9d9d";
  let badge = "";

  if (lower.endsWith(".rs")) {
    color = "#dea584";
    badge = "RS";
  } else if (lower.endsWith(".toml")) {
    color = "#9c4221";
    badge = "T";
  } else if (lower.endsWith(".md") || lower.endsWith(".mdx")) {
    color = "#519aba";
    badge = "M";
  } else if (lower.endsWith(".json") || lower.endsWith(".jsonc")) {
    color = "#cbcb41";
    badge = "{}";
  } else if (lower.endsWith(".lock") || lower === "cargo.lock" || lower === "package-lock.json") {
    color = "#eab308";
    badge = "LK";
  } else if (lower.startsWith(".git") || lower === ".alphaignore") {
    color = "#f14e32";
    badge = "G";
  } else if (lower.endsWith(".sh") || lower.endsWith(".bash") || lower.endsWith(".zsh")) {
    color = "#89e051";
    badge = "$";
  } else if (lower.endsWith(".pdf")) {
    color = "#ef4444";
    badge = "PDF";
  } else if (/\.(png|jpe?g|gif|webp|svg|ico|bmp)$/.test(lower)) {
    color = "#a074c4";
    badge = "IM";
  } else if (/\.(ts|tsx)$/.test(lower)) {
    color = "#3178c6";
    badge = "TS";
  } else if (/\.(js|jsx|mjs|cjs)$/.test(lower)) {
    color = "#f1e05a";
    badge = "JS";
  } else if (lower.endsWith(".py")) {
    color = "#3572a5";
    badge = "PY";
  } else if (/\.(c|h|cc|cpp|hpp|cxx)$/.test(lower)) {
    color = "#519aba";
    badge = "C";
  } else if (/\.(yml|yaml)$/.test(lower)) {
    color = "#a074c4";
    badge = "Y";
  } else if (/\.(css|scss)$/.test(lower)) {
    color = "#563d7c";
    badge = "#";
  } else if (/\.(html|htm)$/.test(lower)) {
    color = "#e34c26";
    badge = "<>";
  } else if (/\.(mp3|wav|ogg|m4a|flac|mp4|webm|mov)$/.test(lower)) {
    color = "#38bdf8";
    badge = "AV";
  }

  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" style={{ flexShrink: 0 }}>
      <path
        d="M3 2.2A1.2 1.2 0 0 1 4.2 1h5.3L13 4.5v9.3a1.2 1.2 0 0 1-1.2 1.2H4.2A1.2 1.2 0 0 1 3 13.8V2.2Z"
        fill="var(--bg-elevated)"
        stroke={color}
        strokeWidth="1.15"
      />
      {badge && (
        <text
          x="8"
          y="11.2"
          textAnchor="middle"
          fill={color}
          fontSize={badge.length >= 3 ? "4.6" : badge.length === 2 ? "5.6" : "6.8"}
          fontWeight="700"
          fontFamily="-apple-system, BlinkMacSystemFont, sans-serif"
        >
          {badge}
        </text>
      )}
    </svg>
  );
}
