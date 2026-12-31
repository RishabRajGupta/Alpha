import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CommandPalette } from "./CommandPalette";
import { GovernanceAuditView } from "./GovernanceAuditView";
import { LeftRail } from "./LeftRail";
import { SettingsPage } from "./SettingsPage";
import { TopBar } from "./TopBar";
import { DEFAULT_SETTINGS } from "../settings/useSettings";
import type { RepoStatus } from "../types/alpha";

const MOCK_STATUS: RepoStatus = {
  unlocked: true,
  repoPath: "/tmp/my-super-long-alpha-repository-folder",
  repoName: "my-super-long-alpha-repository-folder",
  projectIdHex: "a".repeat(64),
  activeBranch: "main",
  headHash: "b".repeat(64),
  headShort: "bbbbbbbbbbbb",
  objectCount: 12,
  chunkCount: 24,
  myRole: "Owner",
  canCommitActiveBranch: true,
  commitBlockReason: null,
  lastVerifiedOk: null,
  lastVerifiedMs: null,
  changes: [],
  durability: {
    state: "SingleCopyAmber",
    label: "Single copy",
    eligibleReplicas: 0,
    rMin: 1,
    exitCode: 9,
    singleCopyRiskAccepted: true,
  },
};

afterEach(() => {
  cleanup();
});

describe("Alpha Desktop UI Fixes", () => {
  it("CommandPalette finds function names inside files, disables autocorrect, and opens at line on Enter", async () => {
    const onOpenFile = vi.fn();
    const onSearchFiles = vi.fn().mockResolvedValue([]);
    const onSearchCode = vi.fn().mockResolvedValue([
      {
        path: "src/engine.rs",
        line: 42,
        column: 8,
        matchLen: 21,
        text: "pub fn compute_merkle_root_v2() -> u64 {",
      },
    ]);

    render(
      <CommandPalette
        open={true}
        actions={[]}
        files={["src/other.rs"]}
        onOpenFile={onOpenFile}
        onSearchFiles={onSearchFiles}
        onSearchCode={onSearchCode}
        onClose={vi.fn()}
      />
    );

    const input = screen.getByPlaceholderText(/Search files/i) as HTMLInputElement;
    expect(input.getAttribute("autocorrect")).toBe("off");
    expect(input.getAttribute("autocapitalize")).toBe("off");
    expect(input.getAttribute("autocomplete")).toBe("off");
    expect(input.getAttribute("spellcheck")).toBe("false");

    fireEvent.change(input, { target: { value: "compute_merkle_root_v2" } });

    await waitFor(() => {
      expect(screen.getByText(/src\/engine\.rs:42/)).toBeInTheDocument();
    });

    fireEvent.keyDown(input, { key: "Enter" });
    expect(onOpenFile).toHaveBeenCalledWith("src/engine.rs", 42);
  });

  it("LeftRail displays repository name instead of Alpha with 28px logo", () => {
    const { container } = render(
      <LeftRail
        status={MOCK_STATUS}
        branches={[{ name: "main", refIdHex: "0".repeat(64), headShort: "bbbbbbbbbbbb", active: true }]}
        activeTab="workspace"
        mode="full"
        width={242}
        onChangeMode={vi.fn()}
        onResizeWidth={vi.fn()}
        onSelectTab={vi.fn()}
        onLock={vi.fn()}
        onSwitchBranch={vi.fn()}
        onCreateBranch={vi.fn().mockResolvedValue(undefined)}
        onOpenSettings={vi.fn()}
      />
    );

    expect(screen.getByText("my-super-long-alpha-repository-folder")).toBeInTheDocument();
    const logoSvg = container.querySelector(".vault-title svg");
    expect(logoSvg).toHaveAttribute("width", "28");
    expect(logoSvg).toHaveAttribute("height", "28");
  });

  it("SettingsPage uses Switch controls, includes Gray folder icon switch, and confirms Reset All Settings", () => {
    const onChange = vi.fn();
    render(
      <SettingsPage
        open={true}
        initialSection="appearance"
        settings={DEFAULT_SETTINGS}
        keybindings={{}}
        sidebarMode="full"
        status={MOCK_STATUS}
        identity={{ exists: false, nodeId: null, label: null, backend: null }}
        onChange={onChange}
        onChangeKeybindings={vi.fn()}
        onChangeSidebarMode={vi.fn()}
        onIdentityChanged={vi.fn().mockResolvedValue(undefined)}
        onCopy={vi.fn()}
        onClose={vi.fn()}
      />
    );

    expect(document.querySelectorAll('input[type="checkbox"]').length).toBe(0);
    const folderSwitch = screen.getByRole("switch", { name: /Gray folder icon for repositories/i });
    expect(folderSwitch).toHaveAttribute("aria-checked", "true");

    fireEvent.click(screen.getByRole("button", { name: "Reset All Settings" }));
    expect(screen.getByText(/Reset all settings to defaults\?/i)).toBeInTheDocument();
  });

  it("GovernanceAuditView shows All branches instead of * and shortens long device IDs", () => {
    const longId = "alpha-id:0123456789abcdef0123456789abcdef0123456789abcdef";
    render(
      <GovernanceAuditView
        policy={{
          version: 1,
          myNodeId: longId,
          myRole: "Owner",
          members: [
            {
              nodeId: longId,
              displayName: "Alice",
              role: "Owner",
              teams: [],
              branchScopes: ["*"],
            },
          ],
          teams: [],
          branchRules: [
            {
              pattern: "*",
              requiredRoleToPush: "Writer",
              minApprovals: 1,
              requiredApproverRoles: ["Owner"],
              allowedTeams: [],
            },
          ],
        }}
        crs={[]}
        branches={[{ name: "main", refIdHex: "0".repeat(64), headShort: "bbbbbbbbbbbb", active: true }]}
        audit={null}
        busy={false}
        onRefreshPolicy={vi.fn().mockResolvedValue(undefined)}
        onAddMember={vi.fn().mockResolvedValue(undefined)}
        onRemoveMember={vi.fn().mockResolvedValue(undefined)}
        onCreateTeam={vi.fn().mockResolvedValue(undefined)}
        onProtectBranch={vi.fn().mockResolvedValue(undefined)}
        onCreateCr={vi.fn().mockResolvedValue(undefined)}
        onApproveCr={vi.fn().mockResolvedValue(undefined)}
        onMergeCheckCr={vi.fn().mockResolvedValue(undefined)}
        onVerifyAudit={vi.fn().mockResolvedValue(undefined)}
        onCopy={vi.fn()}
      />
    );

    expect(screen.getAllByText("All branches").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("alpha-id:0…89abcdef")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy" })).toBeInTheDocument();
  });

  it("LeftRail has gap-free ⌘1..⌘6 shortcuts and TopBar renders Agents menu", () => {
    render(
      <LeftRail
        status={MOCK_STATUS}
        branches={[{ name: "main", refIdHex: "0".repeat(64), headShort: "bbbbbbbbbbbb", active: true }]}
        activeTab="workspace"
        mode="full"
        width={242}
        onChangeMode={vi.fn()}
        onResizeWidth={vi.fn()}
        onSelectTab={vi.fn()}
        onLock={vi.fn()}
        onSwitchBranch={vi.fn()}
        onCreateBranch={vi.fn().mockResolvedValue(undefined)}
        onOpenSettings={vi.fn()}
      />
    );
    for (let i = 1; i <= 6; i++) {
      expect(screen.getByText(`⌘${i}`)).toBeInTheDocument();
    }
    expect(screen.queryByText("⌘7")).not.toBeInTheDocument();

    const onLaunchAgent = vi.fn();
    render(
      <TopBar
        status={MOCK_STATUS}
        syncStatus={{
          state: "synced",
          phase: "synced",
          progressPct: 100,
          lastSyncedAt: Date.now(),
          behindCount: 0,
          updated: false,
        }}
        agents={[
          {
            id: "claude",
            name: "Claude Code",
            command: "claude",
            args: [],
            installed: true,
            resolvedPath: "/usr/local/bin/claude",
            installHint: "Install claude",
            builtin: true,
          },
        ]}
        onOpenSearch={vi.fn()}
        onLaunchAgent={onLaunchAgent}
      />
    );
    fireEvent.click(screen.getByRole("button", { name: /Agents/i }));
    fireEvent.click(screen.getByRole("menuitem", { name: /Claude Code/i }));
    expect(onLaunchAgent).toHaveBeenCalledTimes(1);
  });
});
