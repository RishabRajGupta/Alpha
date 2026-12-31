import { autocompletion, completionKeymap } from "@codemirror/autocomplete";
import {
  copyLineDown,
  copyLineUp,
  deleteLine,
  indentLess,
  indentMore,
  moveLineDown,
  moveLineUp,
  toggleComment,
} from "@codemirror/commands";
import { codeFolding, foldCode, foldGutter, foldKeymap, indentUnit, unfoldCode } from "@codemirror/language";
import {
  closeSearchPanel,
  gotoLine,
  openSearchPanel,
  search,
  searchKeymap,
  selectNextOccurrence,
  selectSelectionMatches,
} from "@codemirror/search";
import { EditorState } from "@codemirror/state";
import { EditorView, keymap } from "@codemirror/view";
import CodeMirror from "@uiw/react-codemirror";
import { listen } from "@tauri-apps/api/event";
import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Button, Modal } from "./ui";
import { alphaApi, normalizeError } from "../api/tauri";
import type {
  FileTreeNode,
  MacAppInfo,
  ParsedExtensionSnippet,
  ParsedExtensionTheme,
  RepoStatus,
  SearchMatch,
  SnapshotInspect,
  SnapshotItem,
  TrashItem,
  WorkingDiff,
} from "../types/alpha";
import {
  buildAlphaEditorTheme,
  buildAlphaSyntaxHighlight,
  buildExtensionEditorTheme,
  buildExtensionSnippetCompletion,
  languageInfoForFile,
} from "./codeEditorTheme";
import { EditorBufferManager } from "./editorBufferManager";
import { VisualMapView } from "./ExplorerView";
import { AlphaVersionLoopIcon } from "./AlphaLogo";
import { FileIcon } from "./FileIcon";
const FileViewer = lazy(() => import("./FileViewer").then((m) => ({ default: m.FileViewer })));
const LivePreviewPane = lazy(() => import("./LivePreviewPane").then((m) => ({ default: m.LivePreviewPane })));
const OutputPanel = lazy(() => import("./OutputPanel").then((m) => ({ default: m.OutputPanel })));

function isLivePreviewPath(relPath: string | null | undefined): boolean {
  if (!relPath) return false;
  const ext = relPath.split(".").pop()?.toLowerCase() ?? "";
  return ext === "md" || ext === "mdx" || ext === "html" || ext === "htm" || ext === "css";
}
import { type AlphaSettings, resolveTheme } from "../settings/useSettings";

function isBinaryViewerPath(relPath: string): boolean {
  const ext = relPath.split(".").pop()?.toLowerCase() ?? "";
  return [
    "pdf",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "webp",
    "svg",
    "ico",
    "bmp",
    "mp3",
    "wav",
    "ogg",
    "m4a",
    "flac",
    "aac",
    "mp4",
    "webm",
    "mov",
    "m4v",
    "zip",
    "tar",
    "gz",
    "wasm",
    "exe",
    "dmg",
    "app",
  ].includes(ext);
}

function previewKindForPath(relPath: string): "binary" | "markdown" | "json" | "csv" | "html" | null {
  if (isBinaryViewerPath(relPath)) return "binary";
  const ext = relPath.split(".").pop()?.toLowerCase() ?? "";
  if (ext === "md" || ext === "mdx") return "markdown";
  if (ext === "json") return "json";
  if (ext === "csv") return "csv";
  if (ext === "html" || ext === "htm") return "html";
  return null;
}

interface Props {
  status: RepoStatus;
  snapshots: SnapshotItem[];
  busy: boolean;
  settings?: AlphaSettings;
  activeExtensionTheme?: ParsedExtensionTheme | null;
  extensionSnippets?: Record<string, ParsedExtensionSnippet[]>;
  onCommitSnapshot: (message: string) => Promise<void>;
  onRefresh: () => void;
  onRefreshStatus?: () => void;
  onCopy: (text: string, label: string) => void;
  onWarn?: (title: string, detail?: string) => void;
}

const INSPECTOR_HEIGHT_KEY = "alpha.inspectorHeightPx";

function loadInspectorHeight(): number {
  try {
    const raw = localStorage.getItem(INSPECTOR_HEIGHT_KEY);
    if (raw) {
      const n = Number(raw);
      if (Number.isFinite(n)) return Math.max(140, Math.min(520, n));
    }
  } catch {
    // ignore storage errors
  }
  return 220;
}

function formatRelativeTime(tsMs: number): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - tsMs) / 1000));
  if (diffSec < 45) return "just now";
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function flattenFiles(nodes: FileTreeNode[]): FileTreeNode[] {
  const out: FileTreeNode[] = [];
  for (const n of nodes) {
    if (n.isDir) {
      out.push(...flattenFiles(n.children));
    } else {
      out.push(n);
    }
  }
  return out;
}

function middleTruncateLabel(name: string, maxLen = 22): string {
  if (name.length <= maxLen) return name;
  const keep = Math.floor((maxLen - 1) / 2);
  return `${name.slice(0, keep)}…${name.slice(-(maxLen - 1 - keep))}`;
}

export function WorkspaceView({
  status,
  snapshots,
  busy,
  settings,
  activeExtensionTheme,
  extensionSnippets,
  onCommitSnapshot,
  onRefresh,
  onRefreshStatus,
  onCopy,
  onWarn,
}: Props) {
  const [leftTab, setLeftTab] = useState<"files" | "search" | "changes" | "trash">("files");
  const [filesViewMode, setFilesViewMode] = useState<"tree" | "map">("tree");
  const [leftPaneWidth, setLeftPaneWidth] = useState<number>(256);
  const [draggingLeft, setDraggingLeft] = useState(false);
  const [tree, setTree] = useState<FileTreeNode[]>([]);
  const [treeLoading, setTreeLoading] = useState(false);
  const [treeError, setTreeError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchCase, setSearchCase] = useState(false);
  const [searchResults, setSearchResults] = useState<SearchMatch[]>([]);
  const [searching, setSearching] = useState(false);
  const [quickOpenOpen, setQuickOpenOpen] = useState(false);
  const [quickOpenQuery, setQuickOpenQuery] = useState("");
  const [quickOpenIdx, setQuickOpenIdx] = useState(0);
  const [contextMenu, setContextMenu] = useState<{
    x: number;
    y: number;
    path: string;
    isDir: boolean;
  } | null>(null);
  const [copiedPath, setCopiedPath] = useState<string | null>(null);
  const [renameModal, setRenameModal] = useState<{
    path: string;
    value: string;
    mode: "rename" | "move";
  } | null>(null);
  const [viewMode, setViewMode] = useState<"edit" | "preview">("edit");
  const [splitPreviewOpen, setSplitPreviewOpen] = useState(false);
  const [livePreviewText, setLivePreviewText] = useState("");
  const [outputOpen, setOutputOpen] = useState(false);
  const [runnerRunNonce, setRunnerRunNonce] = useState(0);
  const [openWithApps, setOpenWithApps] = useState<MacAppInfo[]>([]);
  const [openWithOpen, setOpenWithOpen] = useState(false);
  const [execWarning, setExecWarning] = useState<{
    relPath: string;
    appBundlePath?: string;
  } | null>(null);
  const [lastDeletedTrash, setLastDeletedTrash] = useState<TrashItem | null>(null);
  const [closedTabs, setClosedTabs] = useState<string[]>([]);
  const [selectedTreePath, setSelectedTreePath] = useState<{ path: string; isDir: boolean } | null>(null);
  const [inlineCreate, setInlineCreate] = useState<{ parentDir: string; isDir: boolean } | null>(null);
  const [explorerMoreOpen, setExplorerMoreOpen] = useState(false);
  const [recentFiles, setRecentFiles] = useState<string[]>(() => {
    try {
      const raw = localStorage.getItem("alpha.recentFiles");
      const arr = raw ? (JSON.parse(raw) as string[]) : [];
      return Array.isArray(arr) ? arr.filter((p) => !p.startsWith(".agents/")) : [];
    } catch {
      return [];
    }
  });
  const [expandedDirs, setExpandedDirs] = useState<Record<string, boolean>>({});
  const [newPath, setNewPath] = useState("");
  const [trashItems, setTrashItems] = useState<TrashItem[]>([]);
  const [pendingDeletePath, setPendingDeletePath] = useState<string | null>(null);

  const [editingPath, setEditingPath] = useState<string | null>(null);
  const tabsStorageKey = `alpha.openTabs.v1:${status.repoPath}`;
  const [openTabs, setOpenTabs] = useState<string[]>(() => {
    if (settings && !settings.restoreTabs) return [];
    try {
      const raw = localStorage.getItem(tabsStorageKey);
      const parsed = raw ? (JSON.parse(raw) as unknown) : [];
      return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
    } catch {
      return [];
    }
  });
  const [editorDocValue, setEditorDocValue] = useState("");
  const [editorDirty, setEditorDirty] = useState(false);
  const [editorLoading, setEditorLoading] = useState(false);
  const [editorSaving, setEditorSaving] = useState(false);
  const [editorError, setEditorError] = useState<string | null>(null);
  const [wordWrapOverride, setWordWrapOverride] = useState<boolean | null>(null);
  const [fontSizeOverride, setFontSizeOverride] = useState<number | null>(null);
  const wordWrap = wordWrapOverride ?? settings?.wordWrap ?? false;
  const setWordWrap = (next: boolean | ((prev: boolean) => boolean)) => {
    setWordWrapOverride((prev) =>
      typeof next === "function" ? next(prev ?? settings?.wordWrap ?? false) : next
    );
  };
  const fontSize = fontSizeOverride ?? settings?.editorFontSize ?? 13.5;
  const setFontSize = (next: number | ((prev: number) => number)) => {
    setFontSizeOverride((prev) =>
      typeof next === "function" ? next(prev ?? settings?.editorFontSize ?? 13.5) : next
    );
  };
  useEffect(() => {
    setWordWrapOverride(null);
  }, [settings?.wordWrap]);
  useEffect(() => {
    setFontSizeOverride(null);
  }, [settings?.editorFontSize]);
  useEffect(() => {
    try {
      if (settings && !settings.restoreTabs) {
        localStorage.removeItem(tabsStorageKey);
      } else {
        localStorage.setItem(tabsStorageKey, JSON.stringify(openTabs));
      }
    } catch {
      // ignore
    }
  }, [openTabs, settings?.restoreTabs, tabsStorageKey]);
  const cursorLabelRef = useRef<HTMLSpanElement | null>(null);
  const bufferMgrRef = useRef(new EditorBufferManager());

  const [message, setMessage] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [inspect, setInspect] = useState<SnapshotInspect | null>(null);
  const [inspectLoading, setInspectLoading] = useState(false);
  const [expandedDiff, setExpandedDiff] = useState<Record<string, boolean>>({});

  const [inspectorHeight, setInspectorHeight] = useState<number>(loadInspectorHeight);
  const [draggingRow, setDraggingRow] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const rightPaneRef = useRef<HTMLElement | null>(null);
  const editorViewRef = useRef<import("@codemirror/view").EditorView | null>(null);
  const pendingScrollLineRef = useRef<number | null>(null);

  const [reviewOpen, setReviewOpen] = useState(false);
  const [reviewMessage, setReviewMessage] = useState("");
  const [reviewPreviewPath, setReviewPreviewPath] = useState<string | null>(null);
  const [workingDiff, setWorkingDiff] = useState<WorkingDiff | null>(null);
  const [workingDiffLoading, setWorkingDiffLoading] = useState(false);
  const [workingDiffModalOpen, setWorkingDiffModalOpen] = useState(false);
  const [externalConflict, setExternalConflict] = useState<{
    path: string;
    diskText: string;
  } | null>(null);
  const [compareOpen, setCompareOpen] = useState(false);

  const langInfo = useMemo(
    () => (editingPath ? languageInfoForFile(editingPath) : { label: "Plain Text", extensions: [] }),
    [editingPath]
  );

  const editorExtensions = useMemo(() => {
    const tabStr =
      settings?.indentWithSpaces === false
        ? "\t"
        : " ".repeat(settings?.tabWidth ?? 2);
    const themeExts = activeExtensionTheme
      ? buildExtensionEditorTheme(
          activeExtensionTheme,
          fontSize,
          settings?.editorFontFamily ?? "sf-mono",
          settings?.editorLineHeight ?? 1.5
        )
      : [
          buildAlphaEditorTheme(
            fontSize,
            settings?.editorFontFamily ?? "sf-mono",
            settings?.editorLineHeight ?? 1.5,
            resolveTheme(settings?.theme)
          ),
          buildAlphaSyntaxHighlight(resolveTheme(settings?.theme)),
        ];

    const langKey = langInfo.label.toLowerCase();
    const matchedSnippets = extensionSnippets?.[langKey] ?? [];
    const snippetSource = buildExtensionSnippetCompletion(matchedSnippets);

    return [
      EditorView.contentAttributes.of({
        autocorrect: "off",
        autocapitalize: "off",
        autocomplete: "off",
        spellcheck: "false",
      }),
      ...themeExts,
      ...langInfo.extensions,
      indentUnit.of(tabStr),
      EditorState.allowMultipleSelections.of(true),
      EditorView.clickAddsSelectionRange.of((e) => e.altKey),
      ...(wordWrap ? [EditorView.lineWrapping] : []),
      codeFolding(),
      foldGutter(),
      snippetSource ? autocompletion({ override: [snippetSource] }) : autocompletion(),
      search({ top: true }),
      keymap.of([
        ...searchKeymap,
        ...foldKeymap,
        ...completionKeymap,
        { key: "Mod-d", run: selectNextOccurrence, preventDefault: true },
        { key: "Mod-/", run: toggleComment, preventDefault: true },
        { key: "Mod-g", run: gotoLine, preventDefault: true },
        {
          key: "Mod-s",
          run: () => {
            void saveFile();
            return true;
          },
        },
        {
          key: "Escape",
          run: (view) => closeSearchPanel(view),
        },
      ]),
    ];
  }, [
    fontSize,
    langInfo,
    wordWrap,
    settings?.editorFontFamily,
    settings?.editorLineHeight,
    settings?.tabWidth,
    settings?.indentWithSpaces,
    settings?.theme,
    activeExtensionTheme,
    extensionSnippets,
  ]);

  const loadTree = useCallback(async () => {
    setTreeLoading(true);
    setTreeError(null);
    try {
      const nodes = await alphaApi.repoListTree();
      setTree(nodes);
    } catch (err) {
      setTreeError(normalizeError(err).message);
    } finally {
      setTreeLoading(false);
    }
  }, []);

  const loadTrash = useCallback(async () => {
    try {
      const items = await alphaApi.repoTrashList();
      setTrashItems(items);
    } catch {
      // keep prior trash list on transient error
    }
  }, []);

  useEffect(() => {
    void loadTree();
    void loadTrash();
  }, [loadTree, loadTrash, status.repoPath]);

  const refreshWorkingDiff = useCallback(async () => {
    setWorkingDiffLoading(true);
    try {
      const diff = await alphaApi.repoWorkingDiff();
      setWorkingDiff(diff);
    } catch {
      setWorkingDiff(null);
    } finally {
      setWorkingDiffLoading(false);
    }
  }, []);

  const editingPathRef = useRef<string | null>(null);
  const editorTextRef = useRef("");
  const editorSavedTextRef = useRef("");
  const editorDirtyRef = useRef(false);
  const autoSaveTimerRef = useRef<number | null>(null);
  editingPathRef.current = editingPath;
  editorDirtyRef.current = editorDirty;

  const setLoadedDocument = useCallback((text: string, savedText: string) => {
    if (autoSaveTimerRef.current !== null) {
      window.clearTimeout(autoSaveTimerRef.current);
      autoSaveTimerRef.current = null;
    }
    editorTextRef.current = text;
    editorSavedTextRef.current = savedText;
    const dirty = text !== savedText;
    editorDirtyRef.current = dirty;
    setEditorDocValue(text);
    setLivePreviewText(text);
    setEditorDirty(dirty);
  }, []);

  const flushBackgroundSave = useCallback(
    async (path: string, content: string) => {
      try {
        await alphaApi.repoWriteFile(path, content);
        bufferMgrRef.current.markSaved(path, content);
        if (editingPathRef.current === path) {
          editorSavedTextRef.current = content;
          if (editorTextRef.current === content && editorDirtyRef.current) {
            editorDirtyRef.current = false;
            setEditorDirty(false);
          }
        }
        onRefreshStatus?.();
        void refreshWorkingDiff();
      } catch {
        // silent background retry on next edit/manual save
      }
    },
    [onRefreshStatus, refreshWorkingDiff]
  );

  const scheduleAutoSave = useCallback(
    (path: string, content: string) => {
      if (autoSaveTimerRef.current !== null) {
        window.clearTimeout(autoSaveTimerRef.current);
        autoSaveTimerRef.current = null;
      }
      if (settings && !settings.autoSave) return;
      if (!path || content === editorSavedTextRef.current) return;
      const delay = settings?.autoSaveDelayMs ?? 1500;
      autoSaveTimerRef.current = window.setTimeout(() => {
        autoSaveTimerRef.current = null;
        void flushBackgroundSave(path, content);
      }, delay);
    },
    [flushBackgroundSave, settings]
  );

  useEffect(() => {
    const mgr = bufferMgrRef.current;
    return () => {
      if (autoSaveTimerRef.current !== null) {
        window.clearTimeout(autoSaveTimerRef.current);
      }
      for (const { path, text } of mgr.dirtyEntries()) {
        void alphaApi.repoWriteFile(path, text).catch(() => {});
      }
      mgr.clearAll();
    };
  }, []);

  const openFile = async (relPath: string) => {
    if (editingPath && editingPath !== relPath) {
      const currentText = editorTextRef.current;
      const savedText = editorSavedTextRef.current;
      bufferMgrRef.current.setEdit(editingPath, currentText, savedText);
      if (currentText !== savedText) {
        void flushBackgroundSave(editingPath, currentText);
      }
    }
    setOpenTabs((prev) => (prev.includes(relPath) ? prev : [...prev, relPath]));
    setEditingPath(relPath);
    setSelectedTreePath({ path: relPath, isDir: false });
    if (!relPath.startsWith(".agents/")) {
      setRecentFiles((prev) => {
        const next = [relPath, ...prev.filter((p) => p !== relPath)].slice(0, 8);
        try {
          localStorage.setItem("alpha.recentFiles", JSON.stringify(next));
        } catch {
          // ignore
        }
        return next;
      });
    }
    setEditorError(null);
    setOpenWithOpen(false);
    setFilesViewMode("tree");
    const binaryMode = isBinaryViewerPath(relPath);
    setViewMode(binaryMode ? "preview" : "edit");

    void alphaApi
      .repoListAppsForFile(relPath)
      .then((apps) => setOpenWithApps(apps))
      .catch(() => setOpenWithApps([]));

    if (binaryMode) {
      setLoadedDocument("", "");
      setEditorLoading(false);
      return;
    }

    const cached = bufferMgrRef.current.getBuffer(relPath);
    if (cached && cached.text !== cached.savedText) {
      setLoadedDocument(cached.text, cached.savedText);
      setEditorLoading(false);
      return;
    }

    const seq = bufferMgrRef.current.beginRead();
    setEditorLoading(true);
    try {
      const text = await alphaApi.repoReadFile(relPath);
      if (!bufferMgrRef.current.completeRead(seq, relPath, text)) return;
      setLoadedDocument(text, text);
    } catch (err) {
      if (!bufferMgrRef.current.isCurrentRead(seq)) return;
      const msg = normalizeError(err).message;
      // If a file is non-UTF-8 binary, fall back to built-in FileViewer instead of showing an error.
      if (msg.toLowerCase().includes("binary")) {
        setViewMode("preview");
        setLoadedDocument("", "");
        setEditorError(null);
      } else {
        setEditorError(msg);
        setLoadedDocument("", "");
      }
    } finally {
      if (bufferMgrRef.current.isCurrentRead(seq)) {
        setEditorLoading(false);
      }
    }
  };

  const closeTab = (relPath: string) => {
    const buf = bufferMgrRef.current.getBuffer(relPath);
    if (buf && buf.text !== buf.savedText) {
      void flushBackgroundSave(relPath, buf.text);
    }
    setOpenTabs((prev) => {
      const next = prev.filter((p) => p !== relPath);
      if (editingPath === relPath) {
        const fallback = next[next.length - 1] ?? null;
        if (fallback) {
          void openFile(fallback);
        } else {
          setEditingPath(null);
        }
      }
      return next;
    });
  };

  const saveFile = async () => {
    const path = editingPathRef.current;
    let text = editorTextRef.current;
    if (!path || editorSaving || text === editorSavedTextRef.current) return;
    if (settings?.trimTrailingSpaces) {
      text = text
        .split(/\r?\n/)
        .map((line) => line.replace(/[ \t]+$/g, ""))
        .join(settings.lineEndings === "crlf" ? "\r\n" : "\n");
    } else if (settings?.lineEndings === "crlf") {
      text = text.replace(/\r?\n/g, "\r\n");
    }
    setEditorSaving(true);
    setEditorError(null);
    try {
      await alphaApi.repoWriteFile(path, text);
      bufferMgrRef.current.setEdit(path, text, text);
      if (editingPathRef.current === path && editorTextRef.current === text) {
        editorSavedTextRef.current = text;
        if (editorDirtyRef.current) {
          editorDirtyRef.current = false;
          setEditorDirty(false);
        }
      }
      onRefreshStatus?.();
      void refreshWorkingDiff();
    } catch (err) {
      const msg =
        err && typeof err === "object" && "message" in err
          ? String((err as { message: string }).message)
          : String(err);
      setEditorError(msg);
    } finally {
      setEditorSaving(false);
    }
  };

  useEffect(() => {
    if (!draggingLeft) return;
    document.documentElement.classList.add("is-resizing");
    window.getSelection()?.removeAllRanges();
    const onMove = (e: MouseEvent) => {
      const container = document.querySelector(".split-panes")?.getBoundingClientRect();
      const leftEdge = container ? container.left : 0;
      const next = Math.max(200, Math.min(440, Math.round(e.clientX - leftEdge)));
      setLeftPaneWidth(next);
    };
    const onUp = () => setDraggingLeft(false);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      document.documentElement.classList.remove("is-resizing");
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [draggingLeft]);

  useEffect(() => {
    const onModalKeys = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setContextMenu(null);
        setOpenWithOpen(false);
        setExplorerMoreOpen(false);
        if (quickOpenOpen) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          setQuickOpenOpen(false);
        } else if (renameModal) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          setRenameModal(null);
        } else if (pendingDeletePath) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          setPendingDeletePath(null);
        } else if (execWarning) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          setExecWarning(null);
        } else if (reviewOpen) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          setReviewOpen(false);
        }
        return;
      }

      if (e.key === "Enter" && !e.shiftKey) {
        const active = document.activeElement as HTMLElement | null;
        const onCancelBtn =
          active?.tagName === "BUTTON" &&
          /\b(cancel|close)\b/i.test(active.textContent ?? "");
        if (onCancelBtn) return;

        if (pendingDeletePath) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          void confirmDeletePath();
        } else if (execWarning) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          const req = execWarning;
          setExecWarning(null);
          void executeExternalOpen(req.relPath, req.appBundlePath);
        } else if (reviewOpen && !busy && reviewMessage.trim() && status.changes.length > 0) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          void confirmCommit();
        }
      }
    };
    const onClickClose = () => {
      setContextMenu(null);
      setOpenWithOpen(false);
      setExplorerMoreOpen(false);
    };
    window.addEventListener("keydown", onModalKeys, { capture: true });
    window.addEventListener("click", onClickClose);
    return () => {
      window.removeEventListener("keydown", onModalKeys, { capture: true });
      window.removeEventListener("click", onClickClose);
    };
  }, [quickOpenOpen, renameModal, pendingDeletePath, execWarning, reviewOpen, busy, reviewMessage, status.changes.length]);

  // Open file requested from Global Search / Command Palette
  useEffect(() => {
    const onOpenFileEvent = (e: Event) => {
      const detail = (e as CustomEvent<{ path: string; line?: number }>).detail;
      if (!detail?.path) return;
      if (detail.line && detail.line > 0) {
        pendingScrollLineRef.current = detail.line;
      }
      void openFile(detail.path);
    };
    window.addEventListener("alpha://open-file", onOpenFileEvent);
    const onOpenWorkingDiff = () => {
      void refreshWorkingDiff();
      setWorkingDiffModalOpen(true);
    };
    window.addEventListener("alpha://open-working-diff", onOpenWorkingDiff);
    return () => {
      window.removeEventListener("alpha://open-file", onOpenFileEvent);
      window.removeEventListener("alpha://open-working-diff", onOpenWorkingDiff);
    };
  });

  // Filesystem watcher refresh (preserves dirty editor buffers, offers Compare / Keep / Reload)
  useEffect(() => {
    let unlisten: (() => void) | null = null;
    let disposed = false;
    void listen("alpha://repo-fs-changed", () => {
      if (disposed) return;
      void loadTree();
      onRefresh?.();
      void refreshWorkingDiff();
      const curPath = editingPathRef.current;
      if (!curPath || isBinaryViewerPath(curPath)) return;
      void alphaApi
        .repoReadFile(curPath)
        .then((diskText) => {
          if (editingPathRef.current !== curPath) return;
          if (diskText === editorSavedTextRef.current) return;
          if (!editorDirtyRef.current) {
            setLoadedDocument(diskText, diskText);
          } else {
            setExternalConflict({ path: curPath, diskText });
          }
        })
        .catch(() => {});
    }).then((fn) => {
      if (disposed) fn();
      else unlisten = fn;
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [loadTree, onRefresh, refreshWorkingDiff, setLoadedDocument]);

  // Scroll CodeMirror to target line after file load
  useEffect(() => {
    const targetLine = pendingScrollLineRef.current;
    if (!targetLine || editorLoading || !editorViewRef.current || !editingPath) return;
    const view = editorViewRef.current;
    const maxLine = view.state.doc.lines;
    const lineNo = Math.max(1, Math.min(targetLine, maxLine));
    const lineObj = view.state.doc.line(lineNo);
    pendingScrollLineRef.current = null;
    view.dispatch({
      selection: { anchor: lineObj.from },
      effects: EditorView.scrollIntoView(lineObj.from, { y: "center" }),
    });
  }, [editingPath, editorLoading, editorDocValue]);

  // Execute commands dispatched from the unified Command Registry
  useEffect(() => {
    const onCommand = (e: Event) => {
      const id = (e as CustomEvent<{ id: string }>).detail?.id;
      if (!id) return;
      const view = editorViewRef.current;
      switch (id) {
        case "workbench.action.quickOpen":
          setQuickOpenOpen((v) => !v);
          setQuickOpenQuery("");
          setQuickOpenIdx(0);
          break;
        case "workbench.view.explorer":
          setLeftTab("files");
          break;
        case "workbench.view.changes":
          setLeftTab("changes");
          onRefresh();
          void refreshWorkingDiff();
          break;
        case "workbench.action.findInFiles":
          setLeftTab("search");
          break;
        case "workbench.action.closeActiveTab":
          if (editingPath) {
            setClosedTabs((prev) => [editingPath, ...prev.filter((p) => p !== editingPath)].slice(0, 15));
            closeTab(editingPath);
          }
          break;
        case "workbench.action.closeAllTabs":
          setClosedTabs((prev) => [...openTabs, ...prev].slice(0, 15));
          for (const p of openTabs) {
            const buf = bufferMgrRef.current.getBuffer(p);
            if (buf && buf.text !== buf.savedText) void flushBackgroundSave(p, buf.text);
          }
          setOpenTabs([]);
          setEditingPath(null);
          break;
        case "workbench.action.reopenClosedTab": {
          const [last, ...rest] = closedTabs;
          if (last) {
            setClosedTabs(rest);
            void openFile(last);
          }
          break;
        }
        case "workbench.action.nextTab":
          if (openTabs.length > 1 && editingPath) {
            const idx = openTabs.indexOf(editingPath);
            void openFile(openTabs[(idx + 1) % openTabs.length]);
          }
          break;
        case "workbench.action.previousTab":
          if (openTabs.length > 1 && editingPath) {
            const idx = openTabs.indexOf(editingPath);
            void openFile(openTabs[(idx - 1 + openTabs.length) % openTabs.length]);
          }
          break;
        case "explorer.newFile":
          setLeftTab("files");
          startInlineCreate(false);
          break;
        case "explorer.rename":
          if (pendingDeletePath || renameModal || reviewOpen || execWarning || quickOpenOpen) break;
          if (selectedTreePath) {
            setRenameModal({ path: selectedTreePath.path, value: selectedTreePath.path, mode: "rename" });
          }
          break;
        case "explorer.delete":
          if (pendingDeletePath || renameModal || reviewOpen || execWarning || quickOpenOpen) break;
          if (selectedTreePath) requestDeletePath(selectedTreePath.path);
          else if (editingPath) requestDeletePath(editingPath);
          break;
        case "explorer.copy":
        case "explorer.cut":
          if (selectedTreePath) setCopiedPath(selectedTreePath.path);
          break;
        case "explorer.paste":
          if (copiedPath) {
            const dir = selectedTreePath
              ? selectedTreePath.isDir
                ? selectedTreePath.path
                : selectedTreePath.path.split("/").slice(0, -1).join("/")
              : "";
            void handlePasteIntoDir(dir);
          }
          break;
        case "explorer.undo":
          void handleUndoDelete();
          break;
        case "editor.toggleLivePreview":
          setViewMode("edit");
          setLivePreviewText(editorTextRef.current);
          setSplitPreviewOpen((v) => !v);
          break;
        case "runner.run":
          setOutputOpen(true);
          setRunnerRunNonce((n) => n + 1);
          break;
        case "runner.toggleOutput":
          setOutputOpen((v) => !v);
          break;
        case "editor.action.save":
          void saveFile();
          break;
        case "editor.action.saveAll":
          for (const { path, text } of bufferMgrRef.current.dirtyEntries()) {
            void flushBackgroundSave(path, text);
          }
          void saveFile();
          break;
        case "editor.action.find":
        case "editor.action.replace":
          if (view) openSearchPanel(view);
          break;
        case "editor.action.gotoLine":
          if (view) gotoLine(view);
          break;
        case "editor.action.selectNextOccurrence":
          if (view) selectNextOccurrence(view);
          break;
        case "editor.action.selectAllOccurrences":
          if (view) selectSelectionMatches(view);
          break;
        case "editor.action.toggleComment":
          if (view) toggleComment(view);
          break;
        case "editor.action.moveLinesUp":
          if (view) moveLineUp(view);
          break;
        case "editor.action.moveLinesDown":
          if (view) moveLineDown(view);
          break;
        case "editor.action.copyLinesUp":
          if (view) copyLineUp(view);
          break;
        case "editor.action.copyLinesDown":
          if (view) copyLineDown(view);
          break;
        case "editor.action.deleteLine":
          if (view) deleteLine(view);
          break;
        case "editor.action.indent":
          if (view) indentMore(view);
          break;
        case "editor.action.outdent":
          if (view) indentLess(view);
          break;
        case "editor.action.fold":
          if (view) foldCode(view);
          break;
        case "editor.action.unfold":
          if (view) unfoldCode(view);
          break;
        case "editor.action.toggleWordWrap":
          setWordWrap((w) => !w);
          break;
        case "workbench.action.zoomIn":
          setFontSize((s) => Math.min(22, s + 1));
          break;
        case "workbench.action.zoomOut":
          setFontSize((s) => Math.max(11, s - 1));
          break;
        case "workbench.action.zoomReset":
          setFontSize(13.5);
          break;
        case "vcs.commit":
          openReviewModal();
          break;
      }
    };
    window.addEventListener("alpha://command", onCommand);
    return () => window.removeEventListener("alpha://command", onCommand);
  });

  useEffect(() => {
    if (!draggingRow) return;
    document.documentElement.classList.add("is-resizing");
    window.getSelection()?.removeAllRanges();
    const onMove = (e: MouseEvent) => {
      const el = rightPaneRef.current;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      const maxH = Math.max(180, Math.floor(rect.height * 0.75));
      const nextH = rect.bottom - e.clientY - 140;
      setInspectorHeight(Math.max(140, Math.min(maxH, Math.round(nextH))));
    };
    const onUp = () => setDraggingRow(false);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      document.documentElement.classList.remove("is-resizing");
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [draggingRow]);

  useEffect(() => {
    try {
      localStorage.setItem(INSPECTOR_HEIGHT_KEY, String(inspectorHeight));
    } catch {
      // ignore storage errors
    }
  }, [inspectorHeight]);

  useEffect(() => {
    if (!historyOpen || reviewOpen) return;
    const onCaptureEsc = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setHistoryOpen(false);
      }
    };
    window.addEventListener("keydown", onCaptureEsc, { capture: true });
    return () => window.removeEventListener("keydown", onCaptureEsc, { capture: true });
  }, [historyOpen, reviewOpen]);

  useEffect(() => {
    if (!reviewOpen) return;
    const onCaptureEsc = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setReviewOpen(false);
      }
    };
    window.addEventListener("keydown", onCaptureEsc, { capture: true });
    return () => window.removeEventListener("keydown", onCaptureEsc, { capture: true });
  }, [reviewOpen]);

  useEffect(() => {
    if (status.changes.length > 0) {
      void refreshWorkingDiff();
    } else {
      setWorkingDiff(null);
    }
  }, [status.changes.length, refreshWorkingDiff]);

  const openReviewModal = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (busy) return;
    if (status.changes.length === 0) {
      onWarn?.("Nothing to commit — working tree clean");
      return;
    }
    if (!message.trim()) return;
    if (settings && !settings.commitReview) {
      const msg = message.trim();
      setMessage("");
      void onCommitSnapshot(msg);
      return;
    }
    setReviewMessage(message.trim());
    const firstPath = status.changes[0]?.path ?? null;
    setReviewPreviewPath(firstPath);
    setReviewOpen(true);
    void refreshWorkingDiff();
  };

  const confirmCommit = async () => {
    if (!reviewMessage.trim() || status.changes.length === 0 || busy) return;
    await onCommitSnapshot(reviewMessage.trim());
    setMessage("");
    setReviewOpen(false);
  };

  const handleCopySnap = (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    onCopy(id, "Snapshot ID");
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
  };

  const handleSelectSnap = async (id: string) => {
    if (selectedId === id) {
      setSelectedId(null);
      setInspect(null);
      return;
    }
    setSelectedId(id);
    setInspectLoading(true);
    try {
      const details = await alphaApi.repoSnapshotInspect(id);
      setInspect(details);
    } catch {
      setInspect(null);
    } finally {
      setInspectLoading(false);
    }
  };

  const quickOpenFiles = useMemo(() => {
    const all = flattenFiles(tree).filter((f) => !f.path.startsWith(".agents/"));
    const picked: FileTreeNode[] = [];
    for (const rp of recentFiles) {
      if (picked.length >= 6) break;
      const match = all.find((f) => f.path === rp);
      if (match && !picked.some((p) => p.path === match.path)) picked.push(match);
    }
    const preferred = ["README.md", "PROGRESS.md", "Cargo.toml", "package.json"];
    for (const name of preferred) {
      if (picked.length >= 6) break;
      const match = all.find((f) => f.path === name || f.name === name);
      if (match && !picked.some((p) => p.path === match.path)) picked.push(match);
    }
    for (const f of all) {
      if (picked.length >= 6) break;
      if (f.kind === "code" || f.kind === "doc") {
        if (!picked.some((p) => p.path === f.path)) picked.push(f);
      }
    }
    return picked;
  }, [tree, recentFiles]);

  const deleteToTrash = async (relPath: string) => {
    setPendingDeletePath(null);
    try {
      const trashed = await alphaApi.repoDeleteFile(relPath);
      setLastDeletedTrash(trashed);
      if (editingPath === relPath || editingPath?.startsWith(`${relPath}/`)) {
        setEditingPath(null);
        setLoadedDocument("", "");
      }
      await Promise.all([loadTree(), loadTrash()]);
      onRefreshStatus?.();
      void refreshWorkingDiff();
    } catch (err) {
      onWarn?.("Delete failed", normalizeError(err).message);
    }
  };

  const requestDeletePath = (relPath: string) => {
    if (settings && !settings.confirmBeforeDelete) {
      void deleteToTrash(relPath);
    } else {
      setPendingDeletePath(relPath);
    }
  };

  const confirmDeletePath = async () => {
    const relPath = pendingDeletePath;
    if (!relPath) return;
    await deleteToTrash(relPath);
  };

  const handleUndoDelete = async () => {
    if (!lastDeletedTrash) return;
    const id = lastDeletedTrash.id;
    setLastDeletedTrash(null);
    await handleRestoreTrash(id);
  };

  const handleSearchFiles = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!searchQuery.trim()) {
      setSearchResults([]);
      return;
    }
    setSearching(true);
    try {
      const hits = await alphaApi.repoSearchFiles(searchQuery, searchCase);
      setSearchResults(hits);
    } catch (err) {
      onWarn?.("Search failed", normalizeError(err).message);
    } finally {
      setSearching(false);
    }
  };

  const handleDuplicatePath = async (relPath: string) => {
    const dotIdx = relPath.lastIndexOf(".");
    const slashIdx = relPath.lastIndexOf("/");
    const dest =
      dotIdx > slashIdx
        ? `${relPath.slice(0, dotIdx)}.copy${relPath.slice(dotIdx)}`
        : `${relPath}.copy`;
    try {
      await alphaApi.repoCopyPath(relPath, dest);
      await loadTree();
      onRefreshStatus?.();
      void refreshWorkingDiff();
    } catch (err) {
      onWarn?.("Duplicate failed", normalizeError(err).message);
    }
  };

  const handlePasteIntoDir = async (targetDir: string) => {
    if (!copiedPath) return;
    const base = copiedPath.split("/").pop() ?? copiedPath;
    const dest = targetDir ? `${targetDir}/${base}` : base;
    try {
      await alphaApi.repoCopyPath(copiedPath, dest);
      await loadTree();
      onRefreshStatus?.();
      void refreshWorkingDiff();
    } catch (err) {
      onWarn?.("Paste failed", normalizeError(err).message);
    }
  };

  const handleConfirmRenameMove = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!renameModal) return;
    const nextPath = renameModal.value.trim();
    if (!nextPath || nextPath === renameModal.path) {
      setRenameModal(null);
      return;
    }
    try {
      await alphaApi.repoRenamePath(renameModal.path, nextPath);
      if (editingPath === renameModal.path) {
        setEditingPath(nextPath);
        setOpenTabs((prev) => prev.map((p) => (p === renameModal.path ? nextPath : p)));
      }
      setRenameModal(null);
      await loadTree();
      onRefreshStatus?.();
      void refreshWorkingDiff();
    } catch (err) {
      onWarn?.("Rename failed", normalizeError(err).message);
    }
  };

  const isScriptOrExecExt = (relPath: string) => {
    const ext = relPath.split(".").pop()?.toLowerCase() ?? "";
    return ["sh", "bash", "zsh", "fish", "command", "app", "exe", "bat", "cmd", "ps1", "py", "rb", "pl", "js", "mjs", "ts", "pkg", "dmg"].includes(ext);
  };

  const executeExternalOpen = async (relPath: string, appBundlePath?: string) => {
    try {
      if (appBundlePath) {
        await alphaApi.repoOpenWithApp(relPath, appBundlePath);
      } else {
        const res = await alphaApi.repoOpenFile(relPath);
        if (!res.opened) onWarn?.(res.message, relPath);
      }
    } catch (err) {
      onWarn?.("Open failed", normalizeError(err).message);
    }
  };

  const requestExternalOpen = (relPath: string, appBundlePath?: string, isExecHint?: boolean) => {
    if (isExecHint || isScriptOrExecExt(relPath)) {
      setExecWarning({ relPath, appBundlePath });
    } else {
      void executeExternalOpen(relPath, appBundlePath);
    }
  };

  const handleRestoreTrash = async (trashId: string) => {
    try {
      await alphaApi.repoTrashRestore(trashId);
      await Promise.all([loadTree(), loadTrash()]);
      onRefreshStatus?.();
      void refreshWorkingDiff();
    } catch (err) {
      onWarn?.("Restore failed", normalizeError(err).message);
    }
  };

  const handlePurgeTrash = async (trashId?: string) => {
    try {
      await alphaApi.repoTrashPurge(trashId);
      await loadTrash();
    } catch (err) {
      onWarn?.("Purge failed", normalizeError(err).message);
    }
  };

  const startInlineCreate = (isDir: boolean) => {
    const baseDir = selectedTreePath
      ? selectedTreePath.isDir
        ? selectedTreePath.path
        : selectedTreePath.path.split("/").slice(0, -1).join("/")
      : "";
    if (baseDir) {
      setExpandedDirs((p) => ({ ...p, [baseDir]: true }));
    }
    setNewPath("");
    setInlineCreate({ parentDir: baseDir, isDir });
  };

  const submitInlineCreate = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!inlineCreate) return;
    const rawName = newPath.trim().replace(/^\/+/, "");
    if (!rawName) {
      setInlineCreate(null);
      return;
    }
    const target = inlineCreate.parentDir ? `${inlineCreate.parentDir}/${rawName}` : rawName;
    try {
      await alphaApi.repoCreateFile(target, inlineCreate.isDir);
      const wasFile = !inlineCreate.isDir;
      setInlineCreate(null);
      setNewPath("");
      await loadTree();
      onRefreshStatus?.();
      void refreshWorkingDiff();
      if (wasFile) {
        void openFile(target);
      }
    } catch (err) {
      onWarn?.("Create failed", normalizeError(err).message);
    }
  };

  const renderInlineCreateRow = (depth: number) => {
    if (!inlineCreate) return null;
    return (
      <form
        onSubmit={(e) => void submitInlineCreate(e)}
        style={{
          height: 24,
          display: "flex",
          alignItems: "center",
          gap: 6,
          paddingLeft: 10 + depth * 12,
          paddingRight: 8,
          background: "var(--bg-hover)",
        }}
      >
        <FileIcon name={newPath || "file"} isDir={inlineCreate.isDir} isOpen={false} size={14} />
        <input
          autoFocus
          className="input"
          autoCorrect="off"
          autoCapitalize="off"
          autoComplete="off"
          spellCheck={false}
          style={{
            height: 20,
            fontSize: 13,
            padding: "0 6px",
            borderRadius: 4,
            flex: 1,
          }}
          placeholder={inlineCreate.isDir ? "Folder name…" : "File name…"}
          value={newPath}
          onChange={(e) => setNewPath(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              e.stopPropagation();
              setInlineCreate(null);
              setNewPath("");
            }
          }}
          onBlur={() => {
            if (!newPath.trim()) {
              setInlineCreate(null);
            }
          }}
        />
      </form>
    );
  };

  const filterTreeBySettings = (nodes: FileTreeNode[]): FileTreeNode[] => {
    const showHidden = settings?.showHiddenFiles ?? true;
    const rawPatterns = (settings?.ignorePatterns ?? "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

    const matchesIgnore = (name: string, path: string): boolean => {
      if (!showHidden && name.startsWith(".")) return true;
      const lowerName = name.toLowerCase();
      const lowerPath = path.toLowerCase();
      for (const pat of rawPatterns) {
        if (pat.startsWith("*.")) {
          if (lowerName.endsWith(pat.slice(1))) return true;
        } else if (lowerName === pat || lowerPath.includes(pat)) {
          return true;
        }
      }
      return false;
    };

    const out: FileTreeNode[] = [];
    for (const n of nodes) {
      if (matchesIgnore(n.name, n.path)) continue;
      if (n.isDir) {
        out.push({ ...n, children: filterTreeBySettings(n.children) });
      } else {
        out.push(n);
      }
    }
    return out;
  };

  const renderTreeNodes = (nodes: FileTreeNode[], depth = 0): React.ReactNode => (
    <>
      {inlineCreate && depth === 0 && inlineCreate.parentDir === "" && renderInlineCreateRow(0)}
      {nodes.map((node) => {
        const isOpen = node.isDir ? !!expandedDirs[node.path] : false;
        const selected = node.isDir
          ? selectedTreePath?.path === node.path
          : editingPath === node.path || selectedTreePath?.path === node.path;

        return (
          <div key={node.path}>
            <div
              className={`explorer-tree-row ${selected ? "selected" : ""}`}
              style={{
                height: 24,
                margin: "0 6px",
                padding: "0 8px",
                borderRadius: "var(--radius-sm)",
                cursor: "pointer",
                display: "flex",
                alignItems: "center",
                justifyContent: "flex-start",
                gap: 6,
                background: selected ? "var(--accent-bg)" : undefined,
                border: selected ? "1px solid var(--ring-active)" : "1px solid transparent",
              }}
              onClick={() => {
                setSelectedTreePath({ path: node.path, isDir: node.isDir });
                if (node.isDir) {
                  setExpandedDirs((p) => ({ ...p, [node.path]: !p[node.path] }));
                } else {
                  void openFile(node.path);
                }
              }}
              onContextMenu={(e) => {
                e.preventDefault();
                e.stopPropagation();
                setSelectedTreePath({ path: node.path, isDir: node.isDir });
                setContextMenu({ x: e.clientX, y: e.clientY, path: node.path, isDir: node.isDir });
              }}
              title={node.path}
            >
              {depth > 0 && (
                <span
                  aria-hidden="true"
                  style={{ display: "inline-flex", alignItems: "stretch", height: "100%", flexShrink: 0 }}
                >
                  {Array.from({ length: depth }).map((_, idx) => (
                    <span
                      key={idx}
                      style={{
                        width: 12,
                        height: "100%",
                        borderLeft: "1px solid var(--border-hairline)",
                      }}
                    />
                  ))}
                </span>
              )}
              <span
                style={{
                  width: 12,
                  fontSize: 10,
                  color: "var(--text-secondary)",
                  textAlign: "center",
                  flexShrink: 0,
                  visibility: node.isDir ? "visible" : "hidden",
                }}
              >
                {isOpen ? "▾" : "▸"}
              </span>
              <FileIcon name={node.name} isDir={node.isDir} isOpen={isOpen} size={15} />
              <span
                className="truncate"
                style={{
                  flex: 1,
                  minWidth: 0,
                  textAlign: "left",
                  fontSize: 13,
                  fontWeight: 400,
                  fontFamily: "var(--font-sans)",
                  color: "var(--text-primary)",
                }}
              >
                {middleTruncateLabel(node.name, 26)}
              </span>
            </div>
            {node.isDir && isOpen && (
              <>
                {inlineCreate && inlineCreate.parentDir === node.path && renderInlineCreateRow(depth + 1)}
                {renderTreeNodes(node.children, depth + 1)}
              </>
            )}
          </div>
        );
      })}
    </>
  );

  return (
    <div className="split-panes" style={{ position: "relative", userSelect: draggingRow ? "none" : undefined }}>
      {/* Left Rail: Files, Search, Changes & Trash */}
      <section
        className="split-pane"
        style={{
          width: leftPaneWidth,
          flexShrink: 0,
          background: "var(--bg-chrome-solid)",
        }}
      >
        <div className="pane-header" style={{ padding: "4px 6px" }}>
          <div
            style={{
              width: "100%",
              display: "grid",
              gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
              gap: 2,
            }}
          >
            <button
              type="button"
              onClick={() => setLeftTab("files")}
              title="Explorer"
              aria-label="Files"
              style={{
                height: 32,
                border: "none",
                borderRadius: "var(--radius-sm)",
                background: leftTab === "files" ? "var(--bg-hover)" : "transparent",
                color: leftTab === "files" ? "var(--text-primary)" : "var(--text-secondary)",
                borderBottom: leftTab === "files" ? "2px solid var(--accent)" : "2px solid transparent",
                cursor: "pointer",
                padding: 0,
                display: "grid",
                placeItems: "center",
              }}
            >
              <svg width="17" height="17" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5">
                <path d="M2 4a1 1 0 0 1 1-1h3.2l1.2 1.3H13a1 1 0 0 1 1 1v6.7a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V4Z" />
              </svg>
            </button>
            <button
              type="button"
              onClick={() => setLeftTab("search")}
              title="Search across files (⇧⌘F)"
              aria-label="Search"
              style={{
                height: 32,
                border: "none",
                borderRadius: "var(--radius-sm)",
                background: leftTab === "search" ? "var(--bg-hover)" : "transparent",
                color: leftTab === "search" ? "var(--text-primary)" : "var(--text-secondary)",
                borderBottom: leftTab === "search" ? "2px solid var(--accent)" : "2px solid transparent",
                cursor: "pointer",
                padding: 0,
                display: "grid",
                placeItems: "center",
              }}
            >
              <svg width="17" height="17" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5">
                <circle cx="7" cy="7" r="4.5" />
                <path d="m10.4 10.4 3.4 3.4" />
              </svg>
            </button>
            <button
              type="button"
              onClick={() => {
                setLeftTab("changes");
                onRefresh();
                void refreshWorkingDiff();
              }}
              title={`Uncommitted Changes (${status.changes.length})`}
              aria-label="Changes"
              style={{
                height: 32,
                border: "none",
                borderRadius: "var(--radius-sm)",
                background: leftTab === "changes" ? "var(--bg-hover)" : "transparent",
                color: leftTab === "changes" ? "var(--text-primary)" : "var(--text-secondary)",
                borderBottom: leftTab === "changes" ? "2px solid var(--accent)" : "2px solid transparent",
                cursor: "pointer",
                padding: 0,
                display: "grid",
                placeItems: "center",
                position: "relative",
              }}
            >
              <svg width="17" height="17" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5">
                <circle cx="4.5" cy="4" r="1.6" />
                <circle cx="4.5" cy="12" r="1.6" />
                <circle cx="11.5" cy="8" r="1.6" />
                <path d="M4.5 5.6v4.8M6 4.8l4 2.4" />
              </svg>
              {status.changes.length > 0 && (
                <span
                  style={{
                    position: "absolute",
                    top: 2,
                    right: 6,
                    fontSize: 10,
                    fontWeight: 600,
                    color: "var(--accent)",
                  }}
                >
                  {status.changes.length}
                </span>
              )}
            </button>
            <button
              type="button"
              onClick={() => {
                setLeftTab("trash");
                void loadTrash();
              }}
              title={`Recycle Bin (${trashItems.length})`}
              aria-label="Trash"
              style={{
                height: 32,
                border: "none",
                borderRadius: "var(--radius-sm)",
                background: leftTab === "trash" ? "var(--bg-hover)" : "transparent",
                color: leftTab === "trash" ? "var(--text-primary)" : "var(--text-secondary)",
                borderBottom: leftTab === "trash" ? "2px solid var(--accent)" : "2px solid transparent",
                cursor: "pointer",
                padding: 0,
                display: "grid",
                placeItems: "center",
                position: "relative",
              }}
            >
              <svg width="17" height="17" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5">
                <path d="M3 4.5h10M6 4.5V3h4v1.5M4.5 4.5l.7 8.5h5.6l.7-8.5" />
              </svg>
              {trashItems.length > 0 && (
                <span
                  style={{
                    position: "absolute",
                    top: 2,
                    right: 6,
                    fontSize: 10,
                    fontWeight: 600,
                    color: "var(--text-secondary)",
                  }}
                >
                  {trashItems.length}
                </span>
              )}
            </button>
          </div>
        </div>

        {leftTab === "files" && (
          <div style={{ padding: "5px 10px", borderBottom: "1px solid var(--border-hairline)", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, position: "relative" }}>
            <span className="truncate" style={{ fontSize: 12, fontWeight: 600, letterSpacing: "0.02em", color: "var(--text-secondary)", flex: 1, minWidth: 0 }}>
              Explorer
            </span>
            <div style={{ display: "flex", alignItems: "center", gap: 2, flexShrink: 0 }}>
              <button
                type="button"
                className="explorer-action-btn"
                style={{ width: 28, height: 28, background: "transparent", border: "none", color: "var(--text-secondary)", display: "grid", placeItems: "center", borderRadius: "var(--radius-sm)", cursor: "pointer" }}
                onClick={() => startInlineCreate(false)}
                title="New File (⌘N)"
                aria-label="New File"
              >
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.35">
                  <path d="M9 1.5H4a1 1 0 0 0-1 1v11a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1V5.5L9 1.5Z" />
                  <path d="M8 7v4M6 9h4" />
                </svg>
              </button>
              <button
                type="button"
                className="explorer-action-btn"
                style={{ width: 28, height: 28, background: "transparent", border: "none", color: "var(--text-secondary)", display: "grid", placeItems: "center", borderRadius: "var(--radius-sm)", cursor: "pointer" }}
                onClick={() => startInlineCreate(true)}
                title="New Folder"
                aria-label="New Folder"
              >
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.35">
                  <path d="M2 4a1 1 0 0 1 1-1h3.2l1.2 1.3H13a1 1 0 0 1 1 1v6.7a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V4Z" />
                  <path d="M8 6.8v3.6M6.2 8.6h3.6" />
                </svg>
              </button>
              <button
                type="button"
                className="explorer-action-btn"
                style={{ width: 28, height: 28, background: "transparent", border: "none", color: "var(--text-secondary)", display: "grid", placeItems: "center", borderRadius: "var(--radius-sm)", cursor: "pointer" }}
                onClick={() => void loadTree()}
                title="Refresh Explorer (⌘R)"
                aria-label="Refresh Explorer"
              >
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.35">
                  <path d="M13.5 8a5.5 5.5 0 1 1-1.4-3.7M13.5 2.5v2.7h-2.7" />
                </svg>
              </button>
              <button
                type="button"
                className="explorer-action-btn"
                style={{ width: 28, height: 28, background: "transparent", border: "none", color: "var(--text-secondary)", display: "grid", placeItems: "center", borderRadius: "var(--radius-sm)", cursor: "pointer" }}
                onClick={() => setExpandedDirs({})}
                title="Collapse All Folders"
                aria-label="Collapse All"
              >
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.35">
                  <path d="M3 5.5 8 10.5l5-5M3 2.5h10" />
                </svg>
              </button>
              <button
                type="button"
                className="explorer-action-btn"
                style={{ width: 28, height: 28, background: "transparent", border: "none", color: "var(--text-secondary)", display: "grid", placeItems: "center", borderRadius: "var(--radius-sm)", cursor: "pointer", fontSize: 16, lineHeight: 1 }}
                onClick={(e) => {
                  e.stopPropagation();
                  setExplorerMoreOpen((v) => !v);
                }}
                title="More Actions"
                aria-label="More Explorer Actions"
              >
                ⋯
              </button>
            </div>
            {explorerMoreOpen && (
              <div
                onClick={(e) => e.stopPropagation()}
                style={{
                  position: "absolute",
                  top: "100%",
                  right: 8,
                  marginTop: 2,
                  width: 184,
                  zIndex: 90,
                  background: "var(--bg-elevated)",
                  border: "1px solid var(--border-strong)",
                  borderRadius: "var(--radius-md)",
                  padding: 4,
                  boxShadow: "0 12px 32px rgba(0,0,0,0.55)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 2,
                }}
              >
                <button
                  type="button"
                  className="compact-row"
                  style={{ width: "100%", textAlign: "left", padding: "5px 8px", fontSize: 12.5 }}
                  onClick={() => {
                    setExplorerMoreOpen(false);
                    setFilesViewMode((m) => (m === "tree" ? "map" : "tree"));
                  }}
                >
                  {filesViewMode === "tree" ? "Switch to Map View" : "Switch to Tree View"}
                </button>
                <button
                  type="button"
                  className="compact-row"
                  disabled={!selectedTreePath}
                  style={{ width: "100%", textAlign: "left", padding: "5px 8px", fontSize: 12.5 }}
                  onClick={() => {
                    setExplorerMoreOpen(false);
                    if (selectedTreePath) void handleDuplicatePath(selectedTreePath.path);
                  }}
                >
                  Duplicate
                </button>
                <button
                  type="button"
                  className="compact-row"
                  disabled={!selectedTreePath}
                  style={{ width: "100%", textAlign: "left", padding: "5px 8px", fontSize: 12.5 }}
                  onClick={() => {
                    setExplorerMoreOpen(false);
                    if (selectedTreePath) setCopiedPath(selectedTreePath.path);
                  }}
                >
                  Copy
                </button>
                <button
                  type="button"
                  className="compact-row"
                  disabled={!copiedPath}
                  style={{ width: "100%", textAlign: "left", padding: "5px 8px", fontSize: 12.5 }}
                  onClick={() => {
                    setExplorerMoreOpen(false);
                    const dir = selectedTreePath
                      ? selectedTreePath.isDir
                        ? selectedTreePath.path
                        : selectedTreePath.path.split("/").slice(0, -1).join("/")
                      : "";
                    void handlePasteIntoDir(dir);
                  }}
                >
                  Paste
                </button>
                <button
                  type="button"
                  className="compact-row"
                  disabled={!selectedTreePath}
                  style={{ width: "100%", textAlign: "left", padding: "5px 8px", fontSize: 12.5 }}
                  onClick={() => {
                    setExplorerMoreOpen(false);
                    if (selectedTreePath) void alphaApi.repoRevealFile(selectedTreePath.path);
                  }}
                >
                  Reveal in Finder
                </button>
                <button
                  type="button"
                  className="compact-row"
                  disabled={!lastDeletedTrash}
                  style={{ width: "100%", textAlign: "left", padding: "5px 8px", fontSize: 12.5 }}
                  onClick={() => {
                    setExplorerMoreOpen(false);
                    void handleUndoDelete();
                  }}
                >
                  Undo Delete
                </button>
              </div>
            )}
          </div>
        )}

        <div className="pane-body">
          {leftTab === "files" ? (
            treeLoading && tree.length === 0 ? (
              <div style={{ padding: 14, fontSize: 13, color: "var(--text-muted)" }}>
                Loading files…
              </div>
            ) : treeError && tree.length === 0 ? (
              <div style={{ padding: 14, fontSize: 12, color: "var(--status-red)", display: "flex", flexDirection: "column", gap: 8 }}>
                <span>{treeError}</span>
                <button type="button" className="btn btn-secondary btn-sm" style={{ alignSelf: "flex-start" }} onClick={() => void loadTree()}>
                  Retry
                </button>
              </div>
            ) : (
              renderTreeNodes(filterTreeBySettings(tree))
            )
          ) : leftTab === "search" ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 8, padding: "8px 10px" }}>
              <form onSubmit={(e) => void handleSearchFiles(e)} style={{ display: "flex", gap: 6 }}>
                <input
                  className="input"
                  autoCorrect="off"
                  autoCapitalize="off"
                  autoComplete="off"
                  spellCheck={false}
                  style={{ height: 28, fontSize: 12.5, flex: 1, minWidth: 0 }}
                  placeholder="Search across files…"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
                <button
                  type="button"
                  className={`btn btn-sm ${searchCase ? "btn-primary" : "btn-secondary"}`}
                  style={{ padding: "0 7px" }}
                  onClick={() => setSearchCase((c) => !c)}
                  title="Match Case"
                >
                  Aa
                </button>
                <button type="submit" className="btn btn-primary btn-sm" disabled={searching}>
                  {searching ? "…" : "Go"}
                </button>
              </form>
              {searchResults.length === 0 ? (
                <div style={{ padding: 14, fontSize: 12.5, color: "var(--text-muted)", textAlign: "center" }}>
                  {searchQuery.trim() ? "No matches found." : "Enter text to search across repository files."}
                </div>
              ) : (
                searchResults.map((hit, idx) => (
                  <button
                    key={`${hit.path}:${hit.line}:${idx}`}
                    type="button"
                    className="compact-row"
                    style={{
                      width: "100%",
                      flexDirection: "column",
                      alignItems: "flex-start",
                      gap: 2,
                      padding: "6px 6px",
                      textAlign: "left",
                    }}
                    onClick={() => void openFile(hit.path)}
                  >
                    <span className="mono truncate" style={{ fontSize: 11.5, color: "var(--text-primary)", width: "100%" }}>
                      {hit.path}:{hit.line}
                    </span>
                    <span className="mono truncate" style={{ fontSize: 11, color: "var(--text-muted)", width: "100%" }}>
                      {hit.preview}
                    </span>
                  </button>
                ))
              )}
            </div>
          ) : leftTab === "trash" ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 8, padding: "10px" }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  paddingBottom: 4,
                  borderBottom: "1px solid var(--border-hairline)",
                }}
              >
                <span style={{ fontSize: 12, color: "var(--text-secondary)", fontWeight: 600 }}>
                  Recycle Bin
                </span>
                {trashItems.length > 0 && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm shrink-0"
                    onClick={() => void handlePurgeTrash()}
                  >
                    Empty Bin
                  </button>
                )}
              </div>
              {trashItems.length === 0 ? (
                <div style={{ padding: 16, textAlign: "center", fontSize: 12.5, color: "var(--text-muted)" }}>
                  Recycle Bin is empty. Deleted files appear here so you can restore them anytime.
                </div>
              ) : (
                trashItems.map((item) => {
                  const formattedSize =
                    item.sizeBytes >= 1024 * 1024
                      ? `${(item.sizeBytes / (1024 * 1024)).toFixed(1)} MB`
                      : item.sizeBytes >= 1024
                        ? `${(item.sizeBytes / 1024).toFixed(1)} KB`
                        : `${item.sizeBytes} B`;
                  return (
                    <div
                      key={item.id}
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 8,
                        padding: "9px 10px",
                        borderRadius: "var(--radius-md)",
                        border: "1px solid var(--border-hairline)",
                        background: "var(--bg-input)",
                        minWidth: 0,
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, minWidth: 0 }}>
                        <span
                          className="mono truncate"
                          style={{ fontSize: 12.5, fontWeight: 500, color: "var(--text-primary)", minWidth: 0, flex: 1 }}
                          title={item.originalPath}
                        >
                          {item.originalPath}
                        </span>
                        <span className="mono shrink-0" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                          {formattedSize}
                        </span>
                      </div>
                      <div style={{ display: "flex", gap: 6, justifyContent: "flex-end" }}>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          style={{ color: "var(--rose-text)", height: 26, padding: "0 10px", fontSize: 12 }}
                          onClick={() => void handlePurgeTrash(item.id)}
                        >
                          Delete
                        </button>
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          style={{ height: 26, padding: "0 10px", fontSize: 12 }}
                          onClick={() => void handleRestoreTrash(item.id)}
                        >
                          Restore
                        </button>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          ) : status.changes.length === 0 ? (
            <div style={{ padding: 16, textAlign: "center", fontSize: 13, color: "var(--text-muted)" }}>
              No uncommitted changes
            </div>
          ) : (
            status.changes.map((c) => {
              const df = workingDiff?.files.find((f) => f.path === c.path);
              return (
                <div
                  key={c.path}
                  className="compact-row"
                  style={{
                    minWidth: 0,
                    cursor: "pointer",
                    background: editingPath === c.path ? "rgba(99,102,241,0.14)" : undefined,
                  }}
                  onClick={() => void openFile(c.path)}
                >
                  <span className="mono truncate" style={{ fontSize: 12.5, minWidth: 0, flex: 1 }} title={c.path}>
                    {c.path}
                  </span>
                  {df && (
                    <span className="mono shrink-0" style={{ fontSize: 11.5 }}>
                      <span style={{ color: "var(--emerald-text)" }}>+{df.additions}</span>{" "}
                      <span style={{ color: "var(--rose-text)" }}>-{df.deletions}</span>
                    </span>
                  )}
                  <span className={`badge-status badge-${c.status} shrink-0`}>{c.status}</span>
                </div>
              );
            })
          )}
        </div>
      </section>

      <div
        role="separator"
        aria-orientation="vertical"
        title="Drag to resize left panel"
        className={`split-resizer ${draggingLeft ? "dragging" : ""}`}
        onMouseDown={(e) => {
          e.preventDefault();
          window.getSelection()?.removeAllRanges();
          setDraggingLeft(true);
        }}
      />

      {/* Center Pane: Inline Code Editor / Viewer / Visual Map + Bottom Commit Bar */}
      <section
        className="split-pane"
        style={{ flex: 1, minWidth: 320 }}
      >
        {leftTab === "files" && filesViewMode === "map" ? (
          <div style={{ flex: 1, minHeight: 0, overflow: "auto" }}>
            <VisualMapView
              nodes={tree}
              expanded={expandedDirs}
              selectedPath={editingPath}
              onToggleDir={(p) => setExpandedDirs((prev) => ({ ...prev, [p]: !prev[p] }))}
              onSelect={(n) => {
                if (!n.isDir) void openFile(n.path);
              }}
              onOpenFile={(p) => void openFile(p)}
            />
          </div>
        ) : editingPath ? (
          <>
            <div
              className="pane-header"
              style={{
                padding: "0 10px 0 4px",
                height: 38,
                minHeight: 38,
                background: "var(--bg-chrome-solid)",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", alignItems: "flex-end", minWidth: 0, overflowX: "auto", flex: 1, height: "100%", gap: 0 }}>
                {openTabs.map((tabPath) => {
                  const active = tabPath === editingPath;
                  const buf = bufferMgrRef.current.getBuffer(tabPath);
                  const isTabDirty = active
                    ? editorDirty
                    : Boolean(buf && buf.text !== buf.savedText);
                  const base = tabPath.split("/").pop() ?? tabPath;
                  return (
                    <div
                      key={tabPath}
                      ref={(el) => {
                        if (active && el) {
                          el.scrollIntoView({ block: "nearest", inline: "nearest" });
                        }
                      }}
                      title={tabPath}
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 7,
                        height: 36,
                        minWidth: 110,
                        maxWidth: 210,
                        padding: "0 12px",
                        borderTopLeftRadius: 6,
                        borderTopRightRadius: 6,
                        fontSize: 13,
                        fontFamily: "var(--font-sans)",
                        cursor: "pointer",
                        background: active ? "var(--bg-canvas)" : "transparent",
                        borderRight: "1px solid var(--border-hairline)",
                        borderTop: active ? "2px solid var(--accent)" : "2px solid transparent",
                        color: active ? "var(--text-primary)" : "var(--text-secondary)",
                        fontWeight: active ? 500 : 400,
                        flexShrink: 0,
                      }}
                      onClick={() => void openFile(tabPath)}
                    >
                      <FileIcon name={base} size={16} />
                      {isTabDirty && (
                        <span
                          style={{
                            width: 6,
                            height: 6,
                            borderRadius: "50%",
                            background: "var(--amber-text)",
                            flexShrink: 0,
                          }}
                        />
                      )}
                      <span className="truncate" style={{ flex: 1, minWidth: 0 }}>{middleTruncateLabel(base, 20)}</span>
                      <button
                        type="button"
                        aria-label={`Close ${base}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          closeTab(tabPath);
                        }}
                        style={{
                          background: "transparent",
                          border: "none",
                          color: "inherit",
                          opacity: 0.65,
                          cursor: "pointer",
                          padding: "0 2px",
                          fontSize: 13,
                          lineHeight: 1,
                        }}
                      >
                        ×
                      </button>
                    </div>
                  );
                })}
              </div>
              <div style={{ display: "flex", gap: 6, alignItems: "center", position: "relative" }} className="shrink-0">
                {previewKindForPath(editingPath) && !isBinaryViewerPath(editingPath) && (
                  <div className="seg-tabs" style={{ padding: 2 }}>
                    <button
                      type="button"
                      className={`seg-tab ${viewMode === "edit" ? "active" : ""}`}
                      style={{ padding: "2px 8px", fontSize: 11.5 }}
                      onClick={() => setViewMode("edit")}
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      className={`seg-tab ${viewMode === "preview" ? "active" : ""}`}
                      style={{ padding: "2px 8px", fontSize: 11.5 }}
                      onClick={() => setViewMode("preview")}
                    >
                      Preview
                    </button>
                  </div>
                )}
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  title="Run active preset in Sandboxed Runner (⌘⇧R)"
                  onClick={() => {
                    setOutputOpen(true);
                    setRunnerRunNonce((n) => n + 1);
                  }}
                >
                  Run ⌘⇧R
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${outputOpen ? "btn-primary" : "btn-ghost"}`}
                  title="Toggle Code Runner Output Panel"
                  onClick={() => setOutputOpen((v) => !v)}
                >
                  Output
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${splitPreviewOpen ? "btn-primary" : "btn-ghost"}`}
                  title="Toggle Live Preview Split Pane (⌘⇧V)"
                  onClick={() => {
                    setViewMode("edit");
                    setLivePreviewText(editorTextRef.current);
                    setSplitPreviewOpen((v) => !v);
                  }}
                >
                  {isLivePreviewPath(editingPath) ? "Split Preview" : "Preview Pane"}
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={(e) => {
                    e.stopPropagation();
                    setOpenWithOpen((v) => !v);
                  }}
                >
                  Open With ▾
                </button>
                {openWithOpen && (
                  <div
                    onClick={(e) => e.stopPropagation()}
                    style={{
                      position: "absolute",
                      top: "100%",
                      right: 0,
                      marginTop: 6,
                      width: 230,
                      zIndex: 90,
                      background: "var(--bg-elevated)",
                      border: "1px solid var(--border-strong)",
                      borderRadius: "var(--radius-md)",
                      padding: 6,
                      boxShadow: "0 16px 40px rgba(0,0,0,0.6)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 2,
                    }}
                  >
                    <button
                      type="button"
                      className="compact-row"
                      style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5 }}
                      onClick={() => {
                        setOpenWithOpen(false);
                        requestExternalOpen(editingPath);
                      }}
                    >
                      System Default App
                    </button>
                    {openWithApps.map((app) => (
                      <button
                        key={app.bundlePath}
                        type="button"
                        className="compact-row"
                        style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5 }}
                        onClick={() => {
                          setOpenWithOpen(false);
                          requestExternalOpen(editingPath, app.bundlePath);
                        }}
                      >
                        <span className="truncate">{app.name}</span>
                        {app.isDefault && <span className="muted" style={{ fontSize: 11 }}>Default</span>}
                      </button>
                    ))}
                    <button
                      type="button"
                      className="compact-row"
                      style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5, borderTop: "1px solid var(--border-hairline)", marginTop: 2 }}
                      onClick={() => {
                        setOpenWithOpen(false);
                        void alphaApi.repoRevealFile(editingPath);
                      }}
                    >
                      Reveal in Finder
                    </button>
                  </div>
                )}
                {viewMode === "edit" && !isBinaryViewerPath(editingPath) && editorDirty && (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={editorSaving}
                    onClick={() => void saveFile()}
                  >
                    {editorSaving ? "Saving…" : "Save ⌘S"}
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  title="Run active preset in Sandboxed Runner (⌘⇧R)"
                  onClick={() => {
                    setOutputOpen(true);
                    setRunnerRunNonce((n) => n + 1);
                  }}
                >
                  Run ⌘⇧R
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${outputOpen ? "btn-primary" : "btn-ghost"}`}
                  title="Toggle Code Runner Output Panel"
                  onClick={() => setOutputOpen((v) => !v)}
                >
                  Output
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${splitPreviewOpen ? "btn-primary" : "btn-ghost"}`}
                  title="Toggle Live Preview Split Pane (⌘⇧V)"
                  onClick={() => {
                    setViewMode("edit");
                    setLivePreviewText(editorTextRef.current);
                    setSplitPreviewOpen((v) => !v);
                  }}
                >
                  {isLivePreviewPath(editingPath) ? "Split Preview" : "Preview Pane"}
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setHistoryOpen((v) => !v)}
                >
                  History ({snapshots.length})
                </button>
              </div>
            </div>
            {/* External edit conflict guard (never silently overwrite dirty buffer) */}
            {externalConflict && externalConflict.path === editingPath && (
              <div
                role="alert"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                  padding: "6px 12px",
                  background: "var(--amber-bg)",
                  borderBottom: "1px solid var(--amber-border)",
                  color: "var(--amber-text)",
                  fontSize: 12,
                }}
              >
                <span>File changed on disk while you have unsaved edits.</span>
                <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
                  <Button size="sm" variant="secondary" onClick={() => setCompareOpen(true)}>
                    Compare
                  </Button>
                  <Button size="sm" variant="secondary" onClick={() => setExternalConflict(null)}>
                    Keep Mine
                  </Button>
                  <Button
                    size="sm"
                    variant="primary"
                    onClick={() => {
                      setLoadedDocument(externalConflict.diskText, externalConflict.diskText);
                      setExternalConflict(null);
                      setCompareOpen(false);
                    }}
                  >
                    Reload
                  </Button>
                </div>
              </div>
            )}
            {/* Breadcrumb path bar (only for nested files) */}
            {editingPath.includes("/") && (
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 6,
                  padding: "4px 12px",
                  fontSize: 12,
                  color: "var(--text-secondary)",
                  background: "var(--bg-canvas)",
                  borderBottom: "1px solid var(--border-hairline)",
                  overflow: "hidden",
                }}
                title={editingPath}
              >
                <span className="truncate">{editingPath.split("/").join(" › ")}</span>
              </div>
            )}
            {viewMode === "preview" && previewKindForPath(editingPath) ? (
              <Suspense fallback={<div className="view-loading" role="status">Loading…</div>}>
              <FileViewer
                relPath={editingPath}
                textContent={editorTextRef.current}
                mode={previewKindForPath(editingPath) ?? "binary"}
                onOpenWithRequest={(p, appPath, isExec) => requestExternalOpen(p, appPath, isExec)}
                onReveal={(p) => void alphaApi.repoRevealFile(p)}
              />
              </Suspense>
            ) : editorLoading ? (
              <div style={{ padding: 20, fontSize: 13.5, color: "var(--text-muted)" }}>
                Loading file…
              </div>
            ) : editorError ? (
              <div style={{ padding: 20, fontSize: 13.5, color: "var(--rose-text)" }}>
                {editorError}
              </div>
            ) : (
              <>
                <div style={{ flex: 1, minHeight: 0, display: "flex", overflow: "hidden" }}>
                  <div
                    style={{ flex: 1, minWidth: 0, minHeight: 0, overflow: "hidden" }}
                    onKeyDown={(e) => {
                      if (e.key === "Escape" && editorViewRef.current) {
                        if (closeSearchPanel(editorViewRef.current)) {
                          e.preventDefault();
                          e.stopPropagation();
                        }
                      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
                        e.preventDefault();
                        void saveFile();
                      }
                    }}
                  >
                    <CodeMirror
                      value={editorDocValue}
                      height="100%"
                      style={{ height: "100%" }}
                      theme="none"
                      extensions={editorExtensions}
                      onCreateEditor={(view) => {
                        editorViewRef.current = view;
                      }}
                      onUpdate={(vu) => {
                        if (vu.selectionSet && cursorLabelRef.current) {
                          const head = vu.state.selection.main.head;
                          const lineObj = vu.state.doc.lineAt(head);
                          cursorLabelRef.current.textContent = `Ln ${lineObj.number}, Col ${head - lineObj.from + 1}`;
                        }
                      }}
                      onChange={(val) => {
                        editorTextRef.current = val;
                        if (splitPreviewOpen) {
                          setLivePreviewText(val);
                        }
                        const path = editingPathRef.current;
                        if (path) {
                          bufferMgrRef.current.setEdit(path, val, editorSavedTextRef.current);
                          scheduleAutoSave(path, val);
                        }
                        const nextDirty = val !== editorSavedTextRef.current;
                        if (nextDirty !== editorDirtyRef.current) {
                          editorDirtyRef.current = nextDirty;
                          setEditorDirty(nextDirty);
                        }
                      }}
                      basicSetup={{
                        lineNumbers: settings?.lineNumbers ?? true,
                        highlightActiveLineGutter: true,
                        highlightActiveLine: true,
                        foldGutter: false,
                        bracketMatching: true,
                        closeBrackets: true,
                        autocompletion: true,
                        tabSize: settings?.tabWidth ?? 2,
                        indentOnInput: true,
                        searchKeymap: true,
                      }}
                    />
                  </div>
                  {splitPreviewOpen && (
                    <Suspense fallback={<div className="view-loading" role="status">Loading preview…</div>}>
                      <LivePreviewPane
                        relPath={editingPath}
                        source={livePreviewText}
                        themeMode={settings?.theme === "light" ? "light" : settings?.theme === "midnight" ? "midnight" : "dark"}
                        onClose={() => setSplitPreviewOpen(false)}
                      />
                    </Suspense>
                  )}
                </div>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    padding: "4px 12px",
                    borderTop: "1px solid var(--border-hairline)",
                    background: "var(--bg-chrome-solid)",
                    fontSize: 11.5,
                    color: "var(--text-secondary)",
                    gap: 14,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
                    <span className="mono">{langInfo.label}</span>
                    <button
                      type="button"
                      title="Go to line (⌘G)"
                      onClick={() => {
                        if (editorViewRef.current) gotoLine(editorViewRef.current);
                      }}
                      className="btn-ghost mono"
                      style={{
                        borderRadius: 4,
                        cursor: "pointer",
                        padding: "1px 5px",
                        fontSize: "inherit",
                      }}
                    >
                      <span ref={cursorLabelRef}>Ln 1, Col 1</span>
                    </button>
                    <span>{editorSaving ? "Saving…" : editorDirty ? "Unsaved" : "Saved"}</span>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
                    <button
                      type="button"
                      title="Find & Replace (⌘F)"
                      onClick={() => {
                        if (editorViewRef.current) openSearchPanel(editorViewRef.current);
                      }}
                      className="btn-ghost"
                      style={{
                        borderRadius: 4,
                        cursor: "pointer",
                        padding: "1px 6px",
                        fontSize: "inherit",
                      }}
                    >
                      Find
                    </button>
                    <button
                      type="button"
                      title="Toggle Word Wrap"
                      onClick={() => setWordWrap((w) => !w)}
                      className="btn-ghost"
                      style={{
                        background: wordWrap ? "var(--accent-bg)" : undefined,
                        borderRadius: 4,
                        color: wordWrap ? "var(--accent)" : undefined,
                        cursor: "pointer",
                        padding: "1px 6px",
                        fontSize: "inherit",
                      }}
                    >
                      Wrap
                    </button>
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                      <button
                        type="button"
                        title="Decrease font size"
                        onClick={() => setFontSize((f) => Math.max(11, +(f - 1).toFixed(1)))}
                        className="btn-ghost"
                        style={{
                          borderRadius: 4,
                          cursor: "pointer",
                          padding: "1px 5px",
                        }}
                      >
                        A-
                      </button>
                      <span className="mono">{fontSize}px</span>
                      <button
                        type="button"
                        title="Increase font size"
                        onClick={() => setFontSize((f) => Math.min(20, +(f + 1).toFixed(1)))}
                        className="btn-ghost"
                        style={{
                          borderRadius: 4,
                          cursor: "pointer",
                          padding: "1px 5px",
                        }}
                      >
                        A+
                      </button>
                    </div>
                  </div>
                </div>
              </>
            )}
          </>
        ) : (
          <>
            <div className="pane-header" style={{ padding: "8px 16px", justifyContent: "flex-end" }}>
              <div style={{ display: "flex", gap: 8 }}>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => {
                    onRefresh();
                    void loadTree();
                  }}
                >
                  Refresh
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${outputOpen ? "btn-primary" : "btn-secondary"}`}
                  onClick={() => setOutputOpen((v) => !v)}
                >
                  Output
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setHistoryOpen((v) => !v)}
                >
                  History ({snapshots.length})
                </button>
              </div>
            </div>
            <div
              style={{
                flex: 1,
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                padding: 32,
                gap: 24,
              }}
            >
              <div style={{ opacity: 0.1, color: "var(--text-primary)", pointerEvents: "none" }}>
                <AlphaVersionLoopIcon size={172} monochrome />
              </div>

              <div style={{ width: "min(360px, 90%)", display: "flex", flexDirection: "column", gap: 4 }}>
                {(
                  [
                    {
                      label: "Search Files & Code",
                      keys: ["⌘", "P"],
                      onClick: () =>
                        window.dispatchEvent(new CustomEvent("alpha://open-palette", { detail: { query: "" } })),
                    },
                    {
                      label: "Show All Commands",
                      keys: ["⌘", "⇧", "P"],
                      onClick: () =>
                        window.dispatchEvent(new CustomEvent("alpha://open-palette", { detail: { query: ">" } })),
                    },
                    {
                      label: "Save Changes",
                      keys: ["⌘", "S"],
                      onClick: () => void saveFile(),
                    },
                    {
                      label: "Lock Workspace",
                      keys: ["⌘", "L"],
                      onClick: () =>
                        window.dispatchEvent(new CustomEvent("alpha://command", { detail: { id: "vault.lock" } })),
                    },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.label}
                    type="button"
                    onClick={item.onClick}
                    className="btn-ghost"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      padding: "6px 10px",
                      borderRadius: "var(--radius-sm)",
                      fontSize: 13,
                      cursor: "pointer",
                    }}
                  >
                    <span>{item.label}</span>
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                      {item.keys.map((k) => (
                        <kbd
                          key={k}
                          className="mono"
                          style={{
                            minWidth: 22,
                            height: 22,
                            padding: "0 6px",
                            display: "inline-grid",
                            placeItems: "center",
                            fontSize: 11.5,
                            borderRadius: 5,
                            background: "var(--bg-elevated)",
                            border: "1px solid var(--border-hairline)",
                            color: "var(--text-secondary)",
                          }}
                        >
                          {k}
                        </kbd>
                      ))}
                    </span>
                  </button>
                ))}
              </div>

              {quickOpenFiles.length > 0 && (
                <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8, justifyContent: "center", maxWidth: 460 }}>
                  <span style={{ fontSize: 12, color: "var(--text-muted)" }}>Recent:</span>
                  {quickOpenFiles.slice(0, 4).map((f) => (
                    <button
                      key={f.path}
                      type="button"
                      className="btn-ghost mono"
                      style={{ fontSize: 12, padding: "2px 8px", borderRadius: 5, cursor: "pointer" }}
                      onClick={() => void openFile(f.path)}
                    >
                      {f.path}
                    </button>
                  ))}
                </div>
              )}
            </div>
          </>
        )}

        {/* Compact Bottom Commit Bar (only shown when there are changes) */}
        {status.changes.length > 0 && (
          <form
            onSubmit={openReviewModal}
            className="pane-footer"
            style={{
              display: "flex",
              flexDirection: "column",
              gap: 6,
              padding: "10px 16px",
            }}
          >
            {!status.canCommitActiveBranch && status.commitBlockReason && (
              <div style={{ fontSize: 12, color: "var(--amber-text)", lineHeight: 1.4 }}>
                {status.commitBlockReason}
              </div>
            )}
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <input
                id="snapshot-msg"
                className="input"
                style={{ flex: 1 }}
                disabled={!status.canCommitActiveBranch}
                placeholder={
                  !status.canCommitActiveBranch
                    ? `Read-only on ${status.activeBranch} — local edits saved on disk only`
                    : `Commit message for ${status.changes.length} uncommitted file${status.changes.length === 1 ? "" : "s"}…`
                }
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                onKeyDown={(e) => {
                  if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && status.canCommitActiveBranch) {
                    e.preventDefault();
                    openReviewModal();
                  }
                }}
              />
              <button
                type="submit"
                className="btn btn-primary"
                disabled={busy || !status.canCommitActiveBranch || !message.trim()}
              >
                {busy ? "Committing…" : "Commit"}
                <span className="kbd" style={{ color: "rgba(224, 231, 255, 0.72)", width: "auto", marginLeft: 4 }}>
                  ⌘⏎
                </span>
              </button>
            </div>
          </form>
        )}
        <Suspense fallback={null}>
          <OutputPanel
            open={outputOpen}
            editingPath={editingPath}
            runNonce={runnerRunNonce}
            onClose={() => setOutputOpen(false)}
            onError={onWarn ? (t, e) => onWarn(t, normalizeError(e).message) : undefined}
          />
        </Suspense>
      </section>

      {/* Translucent Slide-Over History Sidebar */}
      {historyOpen && (
        <aside ref={rightPaneRef} className="history-drawer">
          <div className="pane-header">
            <div className="truncate" style={{ minWidth: 0 }}>
              <h2 className="card-title">History</h2>
              <p className="card-subtitle truncate">
                Snapshots on <span className="mono">{status.activeBranch}</span>
              </p>
            </div>
            <div style={{ display: "flex", gap: 6 }} className="shrink-0">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => {
                  onRefresh();
                  void loadTree();
                }}
              >
                Refresh
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setHistoryOpen(false)}
                title="Close History (Esc)"
              >
                ✕
              </button>
            </div>
          </div>

        <div className="pane-body">
          {snapshots.length === 0 ? (
            <div style={{ padding: 20, textAlign: "center", fontSize: 13, color: "var(--text-muted)" }}>
              No snapshots yet. Save your first snapshot below.
            </div>
          ) : (
            <div className="timeline-list">
              {snapshots.map((snap, idx) => (
                <div
                  key={snap.id}
                  className={`commit-row ${selectedId === snap.id ? "selected" : ""}`}
                  onClick={() => void handleSelectSnap(snap.id)}
                >
                  <span
                    className="timeline-dot"
                    style={{
                      background: idx === 0 ? "var(--accent)" : "rgba(255,255,255,0.24)",
                      boxShadow: idx === 0 ? "0 0 8px rgba(99,102,241,0.65)" : undefined,
                    }}
                  />
                  <div style={{ minWidth: 0, flex: 1, display: "flex", flexDirection: "column", gap: 3 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <div
                        className="truncate"
                        style={{ fontSize: 13.5, fontWeight: 600, color: "var(--text-primary)" }}
                        title={snap.message}
                      >
                        {snap.message}
                      </div>
                      {snap.pending && (
                        <span
                          className="pill pill-amber shrink-0"
                          style={{ fontSize: 10, padding: "1px 6px" }}
                          title="Waiting for Owner to sequence this commit"
                        >
                          Pending
                        </span>
                      )}
                    </div>
                    <div className="mono truncate" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      {snap.authorShort} · {formatRelativeTime(snap.timestampMs)}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm shrink-0 mono"
                    style={{
                      color: copiedId === snap.id ? "var(--emerald-text)" : "var(--text-secondary)",
                    }}
                    onClick={(e) => handleCopySnap(snap.id, e)}
                    title={`Copy full ID: ${snap.id}`}
                  >
                    {copiedId === snap.id ? "Copied" : snap.shortId}
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {selectedId && (
          <>
            <div
              role="separator"
              aria-orientation="horizontal"
              className={`row-resizer ${draggingRow ? "dragging" : ""}`}
              onMouseDown={(e) => {
                e.preventDefault();
                setDraggingRow(true);
              }}
              title="Drag up or down to resize File Changes"
            >
              <span className="row-resizer-pill" />
            </div>
            <div
              className="pane-footer"
              style={{
                height: inspectorHeight,
                overflowY: "auto",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                <span className="field-label">File Changes</span>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  style={{ height: 24, padding: "0 8px", fontSize: 11.5 }}
                  onClick={() => {
                    setSelectedId(null);
                    setInspect(null);
                  }}
                >
                  Close
                </button>
              </div>
              {inspectLoading ? (
                <div style={{ fontSize: 13, color: "var(--text-muted)" }}>Loading changes…</div>
              ) : inspect ? (
                <>
                  <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    {inspect.fileCount} file(s) · {formatBytes(inspect.totalBytes)}
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    {inspect.changedFiles.map((f) => {
                      const open = !!expandedDiff[f.path];
                      return (
                        <div
                          key={f.path}
                          style={{
                            border: "1px solid var(--border-hairline)",
                            borderRadius: "var(--radius-sm)",
                            background: "var(--bg-input)",
                            padding: "6px 8px",
                          }}
                        >
                          <div
                            style={{
                              display: "grid",
                              gridTemplateColumns: "1fr auto auto",
                              alignItems: "center",
                              gap: 10,
                              cursor: "pointer",
                            }}
                            onClick={() => {
                              if (f.diffPreview) {
                                setExpandedDiff((p) => ({ ...p, [f.path]: !p[f.path] }));
                              } else {
                                void openFile(f.path);
                              }
                            }}
                          >
                            <span className="mono truncate" style={{ fontSize: 12 }} title={f.path}>
                              {f.path}
                            </span>
                            <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", whiteSpace: "nowrap" }}>
                              {formatBytes(f.oldSize)} → {formatBytes(f.newSize)}
                            </span>
                            <span className={`badge-status badge-${f.status.slice(0, 1).toUpperCase()}`}>
                              {f.status.slice(0, 1).toUpperCase()}
                            </span>
                          </div>
                          {open && f.diffPreview && (
                            <pre
                              className="mono"
                              style={{
                                margin: "6px 0 0",
                                padding: 8,
                                borderRadius: 4,
                                background: "rgba(0,0,0,0.35)",
                                fontSize: 12,
                                lineHeight: 1.45,
                                overflowX: "auto",
                                maxHeight: 120,
                              }}
                            >
                              {f.diffPreview}
                            </pre>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </>
              ) : (
                <div style={{ fontSize: 13, color: "var(--text-muted)" }}>Unable to inspect snapshot.</div>
              )}
            </div>
          </>
        )}

        </aside>
      )}

      {contextMenu && (
        <div
          onClick={(e) => e.stopPropagation()}
          style={{
            position: "fixed",
            left: Math.min(contextMenu.x, window.innerWidth - 220),
            top: Math.min(contextMenu.y, window.innerHeight - 320),
            width: 210,
            zIndex: 210,
            background: "#16171d",
            border: "1px solid var(--border-strong)",
            borderRadius: "var(--radius-md)",
            padding: 6,
            boxShadow: "0 18px 44px rgba(0, 0, 0, 0.7)",
            display: "flex",
            flexDirection: "column",
            gap: 2,
          }}
        >
          {!contextMenu.isDir && (
            <button
              type="button"
              className="compact-row"
              style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5 }}
              onClick={() => {
                const p = contextMenu.path;
                setContextMenu(null);
                void openFile(p);
              }}
            >
              Open in Built-in Viewer
            </button>
          )}
          <button
            type="button"
            className="compact-row"
            style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5 }}
            onClick={() => {
              setSelectedTreePath({ path: contextMenu.path, isDir: contextMenu.isDir });
              setContextMenu(null);
              startInlineCreate(false);
            }}
          >
            New File…
          </button>
          <button
            type="button"
            className="compact-row"
            style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5 }}
            onClick={() => {
              setSelectedTreePath({ path: contextMenu.path, isDir: contextMenu.isDir });
              setContextMenu(null);
              startInlineCreate(true);
            }}
          >
            New Folder…
          </button>
          <button
            type="button"
            className="compact-row"
            style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5 }}
            onClick={() => {
              const p = contextMenu.path;
              setContextMenu(null);
              setRenameModal({ path: p, value: p, mode: "rename" });
            }}
          >
            Rename…
          </button>
          <button
            type="button"
            className="compact-row"
            style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5 }}
            onClick={() => {
              const p = contextMenu.path;
              setContextMenu(null);
              setRenameModal({ path: p, value: p, mode: "move" });
            }}
          >
            Move…
          </button>
          <button
            type="button"
            className="compact-row"
            style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5 }}
            onClick={() => {
              const p = contextMenu.path;
              setContextMenu(null);
              void handleDuplicatePath(p);
            }}
          >
            Duplicate
          </button>
          <button
            type="button"
            className="compact-row"
            style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5 }}
            onClick={() => {
              setCopiedPath(contextMenu.path);
              setContextMenu(null);
            }}
          >
            Copy
          </button>
          {copiedPath && (
            <button
              type="button"
              className="compact-row"
              style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5 }}
              onClick={() => {
                const dir = contextMenu.isDir
                  ? contextMenu.path
                  : contextMenu.path.split("/").slice(0, -1).join("/");
                setContextMenu(null);
                void handlePasteIntoDir(dir);
              }}
            >
              Paste Here
            </button>
          )}
          <button
            type="button"
            className="compact-row"
            style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5 }}
            onClick={() => {
              const p = contextMenu.path;
              setContextMenu(null);
              void alphaApi.repoRevealFile(p);
            }}
          >
            Reveal in Finder
          </button>
          <button
            type="button"
            className="compact-row"
            style={{ width: "100%", textAlign: "left", padding: "6px 8px", fontSize: 12.5, color: "var(--rose-text)", borderTop: "1px solid var(--border-hairline)", marginTop: 2 }}
            onClick={() => {
              const p = contextMenu.path;
              setContextMenu(null);
              requestDeletePath(p);
            }}
          >
            Move to Trash (⌘⌫)
          </button>
        </div>
      )}

      {quickOpenOpen && (() => {
        const allFiles = flattenFiles(tree);
        const q = quickOpenQuery.trim().toLowerCase();
        const matches = (q
          ? allFiles.filter((f) => f.path.toLowerCase().includes(q))
          : allFiles
        ).slice(0, 40);
        return (
          <div
            className="modal-backdrop"
            onClick={() => setQuickOpenOpen(false)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setQuickOpenIdx((i) => (matches.length ? (i + 1) % matches.length : 0));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setQuickOpenIdx((i) => (matches.length ? (i - 1 + matches.length) % matches.length : 0));
              } else if (e.key === "Enter" && matches[quickOpenIdx]) {
                e.preventDefault();
                const chosen = matches[quickOpenIdx].path;
                setQuickOpenOpen(false);
                void openFile(chosen);
              }
            }}
          >
            <div className="palette-card" style={{ background: "var(--bg-elevated)" }} onClick={(e) => e.stopPropagation()}>
              <div style={{ padding: "12px 14px", borderBottom: "1px solid var(--border-hairline)" }}>
                <input
                  autoFocus
                  className="input"
                  autoCorrect="off"
                  autoCapitalize="off"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="Quick Open file by name or path… (⌘P)"
                  value={quickOpenQuery}
                  onChange={(e) => {
                    setQuickOpenQuery(e.target.value);
                    setQuickOpenIdx(0);
                  }}
                  style={{ border: "none", background: "transparent", width: "100%" }}
                />
              </div>
              <div className="list-stack" style={{ maxHeight: 340, overflowY: "auto", padding: 8 }}>
                {matches.length === 0 ? (
                  <div className="empty-state">No matching files</div>
                ) : (
                  matches.map((f, idx) => (
                    <button
                      key={f.path}
                      type="button"
                      onClick={() => {
                        setQuickOpenOpen(false);
                        void openFile(f.path);
                      }}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        width: "100%",
                        flexShrink: 0,
                        padding: "8px 12px",
                        borderRadius: "var(--radius-sm)",
                        background: idx === quickOpenIdx ? "var(--accent-bg)" : "transparent",
                        textAlign: "left",
                      }}
                    >
                      <span className="mono truncate" style={{ fontSize: 12.5 }}>{f.path}</span>
                    </button>
                  ))
                )}
              </div>
            </div>
          </div>
        );
      })()}

      {renameModal && (
        <div className="modal-backdrop" style={{ paddingTop: 0, alignItems: "center" }} onClick={() => setRenameModal(null)}>
          <form
            role="dialog"
            aria-modal="true"
            onSubmit={(e) => void handleConfirmRenameMove(e)}
            onClick={(e) => e.stopPropagation()}
            style={{
              width: "min(440px, 90vw)",
              background: "var(--bg-elevated)",
              border: "1px solid var(--border-strong)",
              borderRadius: "var(--radius-lg)",
              padding: 20,
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            <div style={{ fontSize: 15, fontWeight: 600 }}>
              {renameModal.mode === "move" ? "Move File or Folder" : "Rename File or Folder"}
            </div>
            <input
              autoFocus
              className="input mono"
              autoCorrect="off"
              autoCapitalize="off"
              autoComplete="off"
              spellCheck={false}
              value={renameModal.value}
              onChange={(e) => setRenameModal((prev) => (prev ? { ...prev, value: e.target.value } : null))}
            />
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={() => setRenameModal(null)}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary">
                {renameModal.mode === "move" ? "Move" : "Rename"}
              </button>
            </div>
          </form>
        </div>
      )}

      {execWarning && (
        <div className="modal-backdrop" style={{ paddingTop: 0, alignItems: "center" }} onClick={() => setExecWarning(null)}>
          <div
            role="dialog"
            aria-modal="true"
            onClick={(e) => e.stopPropagation()}
            style={{
              width: "min(440px, 90vw)",
              background: "#121318",
              border: "1px solid var(--amber-border)",
              borderRadius: "var(--radius-lg)",
              padding: 20,
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            <div style={{ fontSize: 15, fontWeight: 600, color: "var(--amber-text)" }}>
              Open Script or Executable Externally?
            </div>
            <div style={{ fontSize: 13, color: "var(--text-secondary)", lineHeight: 1.5 }}>
              <span className="mono" style={{ color: "var(--text-primary)" }}>{execWarning.relPath}</span>{" "}
              is a script or executable file. Opening it in an external application may run code on your Mac.
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={() => setExecWarning(null)}>
                Cancel
              </button>
              <button
                type="button"
                autoFocus
                className="btn btn-primary"
                onClick={() => {
                  const req = execWarning;
                  setExecWarning(null);
                  void executeExternalOpen(req.relPath, req.appBundlePath);
                }}
              >
                Open Externally
              </button>
            </div>
          </div>
        </div>
      )}

      {pendingDeletePath && (
        <div
          className="modal-backdrop"
          style={{ paddingTop: 0, alignItems: "center" }}
          onClick={() => setPendingDeletePath(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Confirm move to Recycle Bin"
            style={{
              width: "min(420px, 90vw)",
              background: "rgba(18, 19, 24, 0.97)",
              backdropFilter: "blur(24px) saturate(140%)",
              border: "1px solid var(--border-strong)",
              borderRadius: "var(--radius-lg)",
              padding: 20,
              display: "flex",
              flexDirection: "column",
              gap: 12,
              boxShadow: "0 24px 64px rgba(0, 0, 0, 0.75)",
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ fontSize: 15, fontWeight: 600 }}>Move file to Recycle Bin?</div>
            <div style={{ fontSize: 13, color: "var(--text-secondary)", lineHeight: 1.5 }}>
              <span className="mono" style={{ color: "var(--text-primary)" }}>{pendingDeletePath}</span>{" "}
              will be moved to the Recycle Bin inside this repository. You can restore it anytime from the{" "}
              <strong>Trash</strong> tab.
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 4 }}>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setPendingDeletePath(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                autoFocus
                className="btn btn-primary"
                onClick={() => void confirmDeletePath()}
              >
                Move to Recycle Bin
              </button>
            </div>
          </div>
        </div>
      )}

      <Modal
        open={compareOpen && externalConflict !== null}
        title="Compare Unsaved Edits vs Disk"
        subtitle={externalConflict?.path}
        onClose={() => setCompareOpen(false)}
        width={780}
        footer={
          externalConflict && (
            <>
              <Button
                variant="secondary"
                onClick={() => {
                  setExternalConflict(null);
                  setCompareOpen(false);
                }}
              >
                Keep Mine
              </Button>
              <Button
                variant="primary"
                onClick={() => {
                  setLoadedDocument(externalConflict.diskText, externalConflict.diskText);
                  setExternalConflict(null);
                  setCompareOpen(false);
                }}
              >
                Reload from Disk
              </Button>
            </>
          )
        }
      >
        {externalConflict && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <span className="field-label">Your Buffer</span>
              <pre className="mono" style={{ maxHeight: 320, overflow: "auto", padding: 10, background: "var(--bg-input)", borderRadius: 6, fontSize: 11.5, margin: 0 }}>
                {editorTextRef.current}
              </pre>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <span className="field-label">On Disk</span>
              <pre className="mono" style={{ maxHeight: 320, overflow: "auto", padding: 10, background: "var(--bg-input)", borderRadius: 6, fontSize: 11.5, margin: 0 }}>
                {externalConflict.diskText}
              </pre>
            </div>
          </div>
        )}
      </Modal>
      <Modal
        open={workingDiffModalOpen}
        title="Working Tree Changes (Alpha VCS Diff)"
        subtitle={`${status.activeBranch} · ${status.changes.length} changed file(s)`}
        onClose={() => setWorkingDiffModalOpen(false)}
        width={760}
        footer={
          <Button variant="primary" onClick={() => setWorkingDiffModalOpen(false)}>
            Close
          </Button>
        }
      >
        {workingDiffLoading ? (
          <div style={{ fontSize: 13, color: "var(--text-secondary)" }}>Computing diff against HEAD…</div>
        ) : !workingDiff || workingDiff.files.length === 0 ? (
          <div style={{ fontSize: 13, color: "var(--text-secondary)" }}>Working tree matches HEAD cleanly.</div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {workingDiff.files.map((f) => (
              <div
                key={f.path}
                style={{
                  border: "1px solid var(--border-hairline)",
                  borderRadius: "var(--radius-md)",
                  overflow: "hidden",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    padding: "6px 10px",
                    background: "var(--bg-chrome-solid)",
                    borderBottom: "1px solid var(--border-hairline)",
                    fontSize: 12,
                  }}
                >
                  <span className="mono">{f.path}</span>
                  <span className="mono">
                    <span style={{ color: "var(--emerald-text)" }}>+{f.additions}</span>{" "}
                    <span style={{ color: "var(--rose-text)" }}>-{f.deletions}</span>
                  </span>
                </div>
                <pre
                  className="mono"
                  style={{
                    margin: 0,
                    padding: 8,
                    maxHeight: 200,
                    overflow: "auto",
                    fontSize: 11.5,
                    background: "var(--bg-canvas)",
                  }}
                >
                  {f.lines.length === 0
                    ? "Diff omitted or binary."
                    : f.lines.map((l) => `${l.kind === "add" ? "+" : l.kind === "del" ? "-" : " "} ${l.text}`).join("\n")}
                </pre>
              </div>
            ))}
          </div>
        )}
      </Modal>
      {reviewOpen && (
        <div
          className="modal-backdrop"
          style={{ paddingTop: 0, alignItems: "center" }}
          onClick={() => setReviewOpen(false)}
        >
          <div
            style={{
              width: "min(760px, 92vw)",
              maxHeight: "84vh",
              background: "rgba(18, 19, 24, 0.97)",
              backdropFilter: "blur(24px) saturate(140%)",
              border: "1px solid var(--border-strong)",
              borderRadius: "var(--radius-lg)",
              display: "flex",
              flexDirection: "column",
              overflow: "hidden",
              boxShadow: "0 24px 64px rgba(0, 0, 0, 0.75)",
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="pane-header">
              <div>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <h2 className="card-title">Review & Commit</h2>
                  {workingDiff && (
                    <span className="mono" style={{ fontSize: 13, fontWeight: 600 }}>
                      <span style={{ color: "var(--emerald-text)" }}>+{workingDiff.totalAdditions}</span>{" "}
                      <span style={{ color: "var(--rose-text)" }}>-{workingDiff.totalDeletions}</span>
                    </span>
                  )}
                </div>
                <p className="card-subtitle">
                  {status.changes.length} uncommitted file{status.changes.length === 1 ? "" : "s"} on{" "}
                  <span className="mono">{status.activeBranch}</span>
                </p>
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setReviewOpen(false)}
              >
                Cancel (Esc)
              </button>
            </div>

            <div style={{ padding: 16, display: "flex", flexDirection: "column", gap: 14, flex: 1, minHeight: 0, overflow: "hidden" }}>
              <div className="field">
                <label className="field-label" htmlFor="review-commit-msg">
                  Commit message
                </label>
                <input
                  id="review-commit-msg"
                  autoFocus
                  className="input"
                  value={reviewMessage}
                  onChange={(e) => setReviewMessage(e.target.value)}
                />
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "290px 1fr", gap: 12, flex: 1, minHeight: 260, overflow: "hidden" }}>
                <div style={{ border: "1px solid var(--border-hairline)", borderRadius: "var(--radius-md)", overflowY: "auto", padding: 6 }}>
                  {status.changes.map((c) => {
                    const df = workingDiff?.files.find((f) => f.path === c.path);
                    return (
                      <div
                        key={c.path}
                        className="compact-row"
                        style={{
                          cursor: "pointer",
                          background: reviewPreviewPath === c.path ? "rgba(99,102,241,0.16)" : undefined,
                        }}
                        onClick={() => setReviewPreviewPath(c.path)}
                      >
                        <span className="mono truncate" style={{ fontSize: 12.5, flex: 1 }} title={c.path}>
                          {c.path}
                        </span>
                        {df && (
                          <span className="mono shrink-0" style={{ fontSize: 11.5 }}>
                            <span style={{ color: "var(--emerald-text)" }}>+{df.additions}</span>{" "}
                            <span style={{ color: "var(--rose-text)" }}>-{df.deletions}</span>
                          </span>
                        )}
                      </div>
                    );
                  })}
                </div>

                <div style={{ border: "1px solid var(--border-hairline)", borderRadius: "var(--radius-md)", background: "rgba(9,9,11,0.65)", overflow: "auto" }}>
                  {(() => {
                    const activeFile = workingDiff?.files.find((f) => f.path === reviewPreviewPath);
                    if (workingDiffLoading && !activeFile) {
                      return <div style={{ padding: 14, fontSize: 13, color: "var(--text-muted)" }}>Computing diff…</div>;
                    }
                    if (!activeFile) {
                      return <div style={{ padding: 14, fontSize: 13, color: "var(--text-muted)" }}>Select a file to view changes</div>;
                    }
                    if (activeFile.lines.length === 0) {
                      return <div style={{ padding: 14, fontSize: 13, color: "var(--text-muted)" }}>No text line differences</div>;
                    }
                    return (
                      <div className="mono" style={{ fontSize: 12.5, lineHeight: 1.55 }}>
                        {activeFile.lines.map((line, idx) => {
                          if (line.kind === "skip") {
                            return (
                              <div
                                key={idx}
                                style={{
                                  padding: "3px 12px",
                                  background: "rgba(255,255,255,0.04)",
                                  color: "var(--text-muted)",
                                  fontSize: 11.5,
                                  borderTop: "1px solid var(--border-hairline)",
                                  borderBottom: "1px solid var(--border-hairline)",
                                }}
                              >
                                {line.text}
                              </div>
                            );
                          }
                          const isAdd = line.kind === "add";
                          const isDel = line.kind === "del";
                          return (
                            <div
                              key={idx}
                              style={{
                                display: "grid",
                                gridTemplateColumns: "38px 38px 18px 1fr",
                                padding: "1px 10px",
                                background: isAdd
                                  ? "rgba(16, 185, 129, 0.14)"
                                  : isDel
                                    ? "rgba(244, 63, 94, 0.14)"
                                    : "transparent",
                                color: isAdd
                                  ? "#a7f3d0"
                                  : isDel
                                    ? "#fecdd3"
                                    : "var(--text-secondary)",
                              }}
                            >
                              <span style={{ color: "var(--text-muted)", userSelect: "none", textAlign: "right", paddingRight: 6 }}>
                                {line.oldLine ?? ""}
                              </span>
                              <span style={{ color: "var(--text-muted)", userSelect: "none", textAlign: "right", paddingRight: 6 }}>
                                {line.newLine ?? ""}
                              </span>
                              <span style={{ userSelect: "none", fontWeight: 600 }}>
                                {isAdd ? "+" : isDel ? "-" : " "}
                              </span>
                              <span style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>{line.text}</span>
                            </div>
                          );
                        })}
                      </div>
                    );
                  })()}
                </div>
              </div>
            </div>

            <div className="pane-footer" style={{ display: "flex", justifyContent: "flex-end", gap: 10 }}>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setReviewOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy || !reviewMessage.trim() || status.changes.length === 0}
                onClick={() => void confirmCommit()}
              >
                {busy
                  ? "Committing…"
                  : `Confirm Commit (${status.changes.length} file${status.changes.length === 1 ? "" : "s"})`}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
