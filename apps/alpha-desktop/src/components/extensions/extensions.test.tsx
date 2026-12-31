import { EditorState } from "@codemirror/state";
import { CompletionContext } from "@codemirror/autocomplete";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { COMMAND_DEFS } from "../../commands/commandRegistry";
import { buildExtensionSnippetCompletion } from "../codeEditorTheme";
import { ExtensionDetailDrawer } from "./ExtensionDetailDrawer";
import { ExtensionsView } from "./ExtensionsView";
import { InstalledView } from "./InstalledView";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

afterEach(() => {
  cleanup();
  mockInvoke.mockReset();
});

describe("Alpha Extension Manager UI", () => {
  it("renders preview and discards staging on Cancel", async () => {
    const onConfirm = vi.fn(async () => {});
    const onCancel = vi.fn(async () => {});
    render(
      <ExtensionDetailDrawer
        mode="preview"
        busy={false}
        preview={{
          token: "stg-123",
          id: "alpha-dev.nord",
          version: "1.0.0",
          displayName: "Nord Theme",
          description: "Arctic dark theme",
          license: "MIT",
          source: "github",
          commitSha: "abcdef1234567890",
          sha256Hex: "a".repeat(64),
          checksumStatus: "verified (integrity only; author identity not verified)",
          permissions: [],
          themesCount: 1,
          snippetsCount: 0,
          commandsCount: 0,
          keybindingsCount: 0,
          warnings: [],
          skippedContributions: [],
        }}
        onConfirm={onConfirm}
        onCancel={onCancel}
      />
    );

    expect(screen.getByText("Nord Theme")).toBeTruthy();
    expect(screen.getByText("None (declarative v1)")).toBeTruthy();
    fireEvent.click(screen.getByText("Cancel & Discard"));
    await waitFor(() => expect(onCancel).toHaveBeenCalledWith("stg-123"));
  });

  it("loads installed extensions, toggles enable state, and reports errors", async () => {
    const installedList = [
      {
        id: "alpha-dev.nord",
        version: "1.0.0",
        displayName: "Nord Theme",
        description: "Arctic dark theme",
        license: "MIT",
        enabled: true,
        pinned: false,
        source: "github",
        commitSha: "abcdef123456",
        sha256Hex: "b".repeat(64),
        checksumVerified: true,
        installedAtMs: 1000,
        installOrder: 1,
        manifest: {
          format: "nativealpha" as const,
          id: "alpha-dev.nord",
          version: "1.0.0",
          displayName: "Nord Theme",
          description: "Arctic dark theme",
          license: "MIT",
          runtime: "declarative",
          permissions: [],
          themes: [{ id: "nord", label: "Nord", path: "themes/nord.json", uiTheme: "vs-dark" }],
          snippets: [],
          commands: [],
          keybindings: [],
          warnings: [],
          skippedContributions: [],
        },
      },
    ];

    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_installed_extensions") return installedList;
      if (cmd === "get_catalog_url") return null;
      if (cmd === "set_extension_enabled") throw new Error("ALPHA-E-EXT-012: disk error");
      return null;
    });

    const onError = vi.fn();
    const onNotify = vi.fn();
    const onContributionsChanged = vi.fn(async () => {});
    render(
      <ExtensionsView
        activeThemeKey={null}
        contributions={null}
        githubModalOpen={false}
        onSetGithubModalOpen={() => {}}
        onApplyTheme={() => {}}
        onContributionsChanged={onContributionsChanged}
        onNotify={onNotify}
        onError={onError}
      />
    );

    await waitFor(() => expect(screen.getByText("Nord Theme")).toBeTruthy());
    fireEvent.click(screen.getByText("Disable"));
    await waitFor(() => expect(onError).toHaveBeenCalled());
  });

  it("restores default theme when active extension theme is cleared", () => {
    const onApplyTheme = vi.fn();
    render(
      <InstalledView
        extensions={[
          {
            id: "alpha-dev.nord",
            version: "1.0.0",
            displayName: "Nord Theme",
            description: "",
            license: "MIT",
            enabled: true,
            pinned: false,
            source: "github",
            commitSha: null,
            sha256Hex: "c".repeat(64),
            checksumVerified: false,
            installedAtMs: 1,
            installOrder: 1,
            manifest: {
              format: "nativealpha",
              id: "alpha-dev.nord",
              version: "1.0.0",
              displayName: "Nord Theme",
              description: "",
              license: "MIT",
              runtime: "declarative",
              permissions: [],
              themes: [{ id: "nord", label: "Nord", path: "themes/nord.json", uiTheme: null }],
              snippets: [],
              commands: [],
              keybindings: [],
              warnings: [],
              skippedContributions: [],
            },
          },
        ]}
        contributions={{
          themes: [
            {
              extensionId: "alpha-dev.nord",
              theme: {
                id: "nord",
                label: "Nord",
                appearance: "dark",
                colors: { "editor.background": "#2e3440" },
                tokenRules: [],
                unmappedScopes: [],
              },
            },
          ],
          snippets: {},
          commands: [],
          keybindings: [],
          conflicts: [],
        }}
        activeThemeKey="alpha-dev.nord:nord"
        busy={false}
        onToggleEnabled={async () => {}}
        onTogglePinned={async () => {}}
        onUninstall={async () => {}}
        onCheckUpdates={async () => {}}
        onApplyTheme={onApplyTheme}
        onInspect={() => {}}
      />
    );

    fireEvent.click(screen.getByText("Restore Default Theme"));
    expect(onApplyTheme).toHaveBeenCalledWith(null);
  });

  it("provides CodeMirror snippet completions and palette entries", () => {
    const source = buildExtensionSnippetCompletion([
      { name: "Println", prefix: "prn", template: "println!(${1});${}", description: "Macro" },
    ]);
    expect(source).not.toBeNull();
    const state = EditorState.create({ doc: "prn" });
    const ctx = new CompletionContext(state, 3, true);
    const res = source!(ctx);
    expect(res && "options" in res ? res.options[0].label : null).toBe("prn");

    expect(COMMAND_DEFS.some((c) => c.id === "nav.extensions" && c.defaultKey === "Mod+6")).toBe(
      true
    );
    expect(COMMAND_DEFS.some((c) => c.id === "extensions.importGithub")).toBe(true);
  });
});
