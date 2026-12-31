import "@xterm/xterm/css/xterm.css";
import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import { Terminal, type ITheme } from "@xterm/xterm";
import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useRef, useState } from "react";
import { alphaApi, normalizeError } from "../api/tauri";
import { Button, Input } from "./ui";

export interface TerminalLaunchRequest {
  title?: string;
  command?: string;
  args?: string[];
  nonce: number;
}

interface Props {
  open: boolean;
  themeKey: string;
  pendingLaunch?: TerminalLaunchRequest | null;
  onOpenSystemTerminal?: () => void;
  onClose: () => void;
  onError?: (title: string, err: unknown) => void;
}

interface TermTab {
  id: string;
  panes: string[];
  titles: Record<string, string>;
  running: Record<string, boolean>;
}

interface TermRuntime {
  term: Terminal;
  fit: FitAddon;
  search: SearchAddon;
  container: HTMLDivElement | null;
}

const HEIGHT_KEY = "alpha.terminalHeight.v1";

function loadTerminalHeight(): number {
  try {
    const v = Number(localStorage.getItem(HEIGHT_KEY));
    return Number.isFinite(v) && v >= 140 && v <= 520 ? v : 240;
  } catch {
    return 240;
  }
}

function readTerminalTheme(): ITheme {
  const s = getComputedStyle(document.documentElement);
  const v = (name: string, fallback: string) => s.getPropertyValue(name).trim() || fallback;
  return {
    background: v("--term-bg", "#18181b"),
    foreground: v("--term-fg", "#e4e4e7"),
    cursor: v("--term-cursor", "#818cf8"),
    selectionBackground: v("--term-selection", "rgba(99, 102, 241, 0.28)"),
    black: v("--term-ansi-black", "#27272a"),
    red: v("--term-ansi-red", "#f87171"),
    green: v("--term-ansi-green", "#34d399"),
    yellow: v("--term-ansi-yellow", "#fbbf24"),
    blue: v("--term-ansi-blue", "#60a5fa"),
    magenta: v("--term-ansi-magenta", "#c084fc"),
    cyan: v("--term-ansi-cyan", "#22d3ee"),
    white: v("--term-ansi-white", "#e4e4e7"),
  };
}

function TerminalPane({
  sessionId,
  themeKey,
  onRegister,
  onFocusPane,
}: {
  sessionId: string;
  themeKey: string;
  onRegister: (id: string, rt: TermRuntime | null) => void;
  onFocusPane: (id: string) => void;
}) {
  const hostRef = useRef<HTMLDivElement>(null);
  const runtimeRef = useRef<TermRuntime | null>(null);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    const term = new Terminal({
      cursorBlink: true,
      fontFamily: 'Menlo, "SF Mono", ui-monospace, monospace',
      fontSize: 12.5,
      lineHeight: 1.35,
      scrollback: 5000,
      theme: readTerminalTheme(),
    });
    const fit = new FitAddon();
    const search = new SearchAddon();
    term.loadAddon(fit);
    term.loadAddon(search);
    term.open(host);
    try {
      fit.fit();
      void alphaApi.terminalResize(sessionId, term.cols, term.rows).catch(() => {});
    } catch {
      // ignore initial fit error when hidden
    }

    const encoder = new TextEncoder();
    const dispData = term.onData((str) => {
      const bytes = Array.from(encoder.encode(str));
      void alphaApi.terminalWrite(sessionId, bytes).catch(() => {});
    });
    const dispResize = term.onResize(({ cols, rows }) => {
      void alphaApi.terminalResize(sessionId, cols, rows).catch(() => {});
    });

    const rt: TermRuntime = { term, fit, search, container: host };
    runtimeRef.current = rt;
    onRegister(sessionId, rt);

    const ro =
      typeof ResizeObserver !== "undefined"
        ? new ResizeObserver(() => {
            try {
              fit.fit();
            } catch {
              // ignore when panel is collapsed
            }
          })
        : null;
    ro?.observe(host);

    return () => {
      ro?.disconnect();
      dispData.dispose();
      dispResize.dispose();
      onRegister(sessionId, null);
      runtimeRef.current = null;
      term.dispose();
    };
  }, [sessionId, onRegister]);

  useEffect(() => {
    if (runtimeRef.current) {
      runtimeRef.current.term.options.theme = readTerminalTheme();
    }
  }, [themeKey]);

  return (
    <div
      ref={hostRef}
      onMouseDown={() => onFocusPane(sessionId)}
      style={{
        flex: 1,
        minWidth: 0,
        minHeight: 0,
        height: "100%",
        padding: "6px 8px",
        background: "var(--term-bg)",
        overflow: "hidden",
      }}
    />
  );
}

export function TerminalPanel({
  open,
  themeKey,
  pendingLaunch,
  onOpenSystemTerminal,
  onClose,
  onError,
}: Props) {
  const [height, setHeight] = useState(loadTerminalHeight);
  const [resizing, setResizing] = useState(false);
  const [tabs, setTabs] = useState<TermTab[]>([]);
  const [activeTabId, setActiveTabId] = useState<string | null>(null);
  const [focusedSessionId, setFocusedSessionId] = useState<string | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchTerm, setSearchTerm] = useState("");
  const runtimesRef = useRef<Map<string, TermRuntime>>(new Map());
  const handledLaunchNonceRef = useRef<number>(0);

  const registerRuntime = useCallback((id: string, rt: TermRuntime | null) => {
    if (rt) {
      runtimesRef.current.set(id, rt);
    } else {
      runtimesRef.current.delete(id);
    }
  }, []);

  const createTab = useCallback(
    async (opts?: { title?: string; command?: string; args?: string[] }) => {
      try {
        const info = await alphaApi.terminalCreate(
          96,
          24,
          opts?.title,
          opts?.command,
          opts?.args
        );
        const tab: TermTab = {
          id: info.id,
          panes: [info.id],
          titles: { [info.id]: info.title },
          running: { [info.id]: info.running },
        };
        setTabs((prev) => [...prev, tab]);
        setActiveTabId(tab.id);
        setFocusedSessionId(info.id);
      } catch (err) {
        onError?.("Failed to start terminal", err);
      }
    },
    [onError]
  );

  const splitActiveTab = useCallback(async () => {
    const tab = tabs.find((t) => t.id === activeTabId);
    if (!tab || tab.panes.length >= 2) return;
    try {
      const info = await alphaApi.terminalCreate(48, 24);
      setTabs((prev) =>
        prev.map((t) =>
          t.id === tab.id
            ? {
                ...t,
                panes: [...t.panes, info.id],
                titles: { ...t.titles, [info.id]: info.title },
                running: { ...t.running, [info.id]: info.running },
              }
            : t
        )
      );
      setFocusedSessionId(info.id);
    } catch (err) {
      onError?.("Failed to split terminal", err);
    }
  }, [tabs, activeTabId, onError]);

  const closeTab = useCallback(
    async (tabId: string) => {
      const tab = tabs.find((t) => t.id === tabId);
      if (!tab) return;
      for (const sid of tab.panes) {
        await alphaApi.terminalClose(sid).catch(() => {});
      }
      setTabs((prev) => {
        const next = prev.filter((t) => t.id !== tabId);
        if (activeTabId === tabId) {
          const fallback = next[next.length - 1] ?? null;
          setActiveTabId(fallback?.id ?? null);
          setFocusedSessionId(fallback?.panes[0] ?? null);
        }
        return next;
      });
    },
    [tabs, activeTabId]
  );

  // Auto-open initial shell when opened for the first time
  useEffect(() => {
    if (open && tabs.length === 0 && !pendingLaunch) {
      void createTab();
    }
  }, [open, tabs.length, pendingLaunch, createTab]);

  // Honor explicit user launch requests (e.g. from Agents menu)
  useEffect(() => {
    if (!pendingLaunch || pendingLaunch.nonce === handledLaunchNonceRef.current) return;
    handledLaunchNonceRef.current = pendingLaunch.nonce;
    void createTab({
      title: pendingLaunch.title,
      command: pendingLaunch.command,
      args: pendingLaunch.args,
    });
  }, [pendingLaunch, createTab]);

  // Listen to batched PTY output + exit events with backpressure ack
  useEffect(() => {
    let unlistenOut: (() => void) | null = null;
    let unlistenExit: (() => void) | null = null;
    let disposed = false;

    void listen<{ sessionId: string; bytes: number[] }>("alpha://terminal-output", (ev) => {
      if (disposed) return;
      const { sessionId, bytes } = ev.payload;
      const rt = runtimesRef.current.get(sessionId);
      if (rt) {
        const arr = new Uint8Array(bytes);
        rt.term.write(arr, () => {
          void alphaApi.terminalAck(sessionId, arr.length).catch(() => {});
        });
      } else {
        void alphaApi.terminalAck(sessionId, bytes.length).catch(() => {});
      }
    }).then((fn) => {
      if (disposed) fn();
      else unlistenOut = fn;
    });

    void listen<{ sessionId: string; exitCode: number | null }>("alpha://terminal-exit", (ev) => {
      if (disposed) return;
      const { sessionId, exitCode } = ev.payload;
      const rt = runtimesRef.current.get(sessionId);
      rt?.term.writeln(`\r\n[Process exited${exitCode !== null ? ` (${exitCode})` : ""}]`);
      setTabs((prev) =>
        prev.map((t) =>
          t.panes.includes(sessionId)
            ? { ...t, running: { ...t.running, [sessionId]: false } }
            : t
        )
      );
    }).then((fn) => {
      if (disposed) fn();
      else unlistenExit = fn;
    });

    return () => {
      disposed = true;
      unlistenOut?.();
      unlistenExit?.();
    };
  }, []);

  // Drag resize
  useEffect(() => {
    if (!resizing) return;
    document.documentElement.classList.add("is-resizing");
    const onMove = (e: MouseEvent) => {
      const next = Math.max(140, Math.min(window.innerHeight - 180, window.innerHeight - e.clientY));
      setHeight(next);
    };
    const onUp = () => setResizing(false);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      document.documentElement.classList.remove("is-resizing");
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [resizing]);

  useEffect(() => {
    try {
      localStorage.setItem(HEIGHT_KEY, String(height));
    } catch {
      // ignore
    }
  }, [height]);

  // Refit active panes when visibility or height changes
  useEffect(() => {
    if (!open) return;
    const t = window.setTimeout(() => {
      const activeTab = tabs.find((x) => x.id === activeTabId);
      for (const sid of activeTab?.panes ?? []) {
        try {
          runtimesRef.current.get(sid)?.fit.fit();
        } catch {
          // ignore
        }
      }
    }, 30);
    return () => window.clearTimeout(t);
  }, [open, height, activeTabId, tabs]);

  if (!open) return null;

  const activeTab = tabs.find((t) => t.id === activeTabId) ?? tabs[0] ?? null;
  const activeSid = focusedSessionId && activeTab?.panes.includes(focusedSessionId)
    ? focusedSessionId
    : activeTab?.panes[0] ?? null;

  const copySelection = async () => {
    if (!activeSid) return;
    const sel = runtimesRef.current.get(activeSid)?.term.getSelection();
    if (!sel) return;
    try {
      await navigator.clipboard.writeText(sel);
    } catch (err) {
      onError?.("Copy failed", normalizeError(err));
    }
  };

  const pasteClipboard = async () => {
    if (!activeSid) return;
    try {
      const text = await navigator.clipboard.readText();
      if (!text) return;
      const bytes = Array.from(new TextEncoder().encode(text));
      await alphaApi.terminalWrite(activeSid, bytes);
    } catch (err) {
      onError?.("Paste failed", normalizeError(err));
    }
  };

  return (
    <section
      aria-label="Terminal"
      style={{
        height,
        flexShrink: 0,
        display: "flex",
        flexDirection: "column",
        borderTop: "1px solid var(--border-strong)",
        background: "var(--bg-chrome-solid)",
        minHeight: 140,
      }}
    >
      {/* Top Drag Resizer */}
      <div
        role="separator"
        aria-orientation="horizontal"
        title="Drag to resize terminal"
        className={`row-resizer ${resizing ? "dragging" : ""}`}
        onMouseDown={(e) => {
          e.preventDefault();
          setResizing(true);
        }}
      >
        <span className="row-resizer-pill" />
      </div>

      {/* Terminal Toolbar & Tabs */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
          padding: "4px 10px",
          borderBottom: "1px solid var(--border-hairline)",
          minHeight: 34,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 4, overflowX: "auto", minWidth: 0 }}>
          {tabs.map((tab) => {
            const isAct = tab.id === activeTab?.id;
            const title = tab.titles[tab.panes[0]] ?? "Terminal";
            return (
              <div
                key={tab.id}
                onClick={() => {
                  setActiveTabId(tab.id);
                  setFocusedSessionId(tab.panes[0] ?? null);
                }}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                  padding: "3px 8px",
                  borderRadius: "var(--radius-sm)",
                  background: isAct ? "var(--bg-elevated)" : "transparent",
                  border: isAct ? "1px solid var(--border-strong)" : "1px solid transparent",
                  color: isAct ? "var(--text-primary)" : "var(--text-secondary)",
                  fontSize: 12,
                  cursor: "pointer",
                  flexShrink: 0,
                }}
              >
                <span className="mono">{title}</span>
                <button
                  type="button"
                  aria-label={`Close ${title}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    void closeTab(tab.id);
                  }}
                  style={{ fontSize: 12, color: "inherit", opacity: 0.7 }}
                >
                  ×
                </button>
              </div>
            );
          })}
          <Button size="sm" variant="ghost" onClick={() => void createTab()} tooltip="New Terminal">
            + New
          </Button>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
          {searchOpen && (
            <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
              <Input
                autoFocus
                noAutocorrect
                placeholder="Find in terminal…"
                value={searchTerm}
                onChange={(e) => {
                  setSearchTerm(e.target.value);
                  if (activeSid && e.target.value) {
                    runtimesRef.current.get(activeSid)?.search.findNext(e.target.value);
                  }
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && activeSid && searchTerm) {
                    if (e.shiftKey) runtimesRef.current.get(activeSid)?.search.findPrevious(searchTerm);
                    else runtimesRef.current.get(activeSid)?.search.findNext(searchTerm);
                  } else if (e.key === "Escape") {
                    setSearchOpen(false);
                  }
                }}
                style={{ width: 150, height: 26, fontSize: 12 }}
              />
              <Button
                size="sm"
                variant="ghost"
                onClick={() => activeSid && searchTerm && runtimesRef.current.get(activeSid)?.search.findPrevious(searchTerm)}
                tooltip="Previous match"
              >
                ↑
              </Button>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => activeSid && searchTerm && runtimesRef.current.get(activeSid)?.search.findNext(searchTerm)}
                tooltip="Next match"
              >
                ↓
              </Button>
            </div>
          )}
          <Button size="sm" variant="ghost" onClick={() => setSearchOpen((v) => !v)} tooltip="Search terminal">
            Find
          </Button>
          <Button size="sm" variant="ghost" onClick={() => void copySelection()} tooltip="Copy selection">
            Copy
          </Button>
          <Button size="sm" variant="ghost" onClick={() => void pasteClipboard()} tooltip="Paste">
            Paste
          </Button>
          <Button
            size="sm"
            variant="ghost"
            disabled={!activeTab || activeTab.panes.length >= 2}
            onClick={() => void splitActiveTab()}
            tooltip="Split terminal pane"
          >
            Split
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              if (activeSid) runtimesRef.current.get(activeSid)?.term.clear();
            }}
            tooltip="Clear buffer"
          >
            Clear
          </Button>
          {onOpenSystemTerminal && (
            <Button
              size="sm"
              variant="secondary"
              onClick={onOpenSystemTerminal}
              tooltip="Open repository in your macOS/system default terminal"
            >
              System Terminal ↗
            </Button>
          )}
          <Button size="sm" variant="ghost" onClick={onClose} tooltip="Hide Terminal (⌃`)" aria-label="Hide Terminal">
            ×
          </Button>
        </div>
      </div>

      {/* Terminal Panes */}
      <div style={{ flex: 1, minHeight: 0, display: "flex", position: "relative" }}>
        {tabs.map((tab) => {
          const isAct = tab.id === activeTab?.id;
          return (
            <div
              key={tab.id}
              style={{
                display: isAct ? "flex" : "none",
                flex: 1,
                minWidth: 0,
                minHeight: 0,
                gap: 1,
                background: "var(--border-hairline)",
              }}
            >
              {tab.panes.map((sid) => (
                <TerminalPane
                  key={sid}
                  sessionId={sid}
                  themeKey={themeKey}
                  onRegister={registerRuntime}
                  onFocusPane={setFocusedSessionId}
                />
              ))}
            </div>
          );
        })}
      </div>
    </section>
  );
}
