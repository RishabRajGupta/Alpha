import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AgentsDrawer } from "./AgentsDrawer";
import { CommandPalette } from "./CommandPalette";
import { GovernanceAuditView } from "./GovernanceAuditView";
import { LeftRail } from "./LeftRail";
import { SettingsPage } from "./SettingsPage";
import { TopBar } from "./TopBar";
import { UnlockScreen } from "./UnlockScreen";
import { Modal } from "./ui";
import { DEFAULT_SETTINGS } from "../settings/useSettings";
import { alphaApi } from "../api/tauri";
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

  it("LeftRail has gap-free ⌘1..⌘6 shortcuts and TopBar toggles Agents drawer", () => {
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

    const onToggleAgents = vi.fn();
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
            installHint: "",
            builtin: false,
          },
        ]}
        agentsOpen={false}
        onOpenSearch={vi.fn()}
        onToggleAgents={onToggleAgents}
      />
    );
    fireEvent.click(screen.getByRole("button", { name: /Agents/i }));
    expect(onToggleAgents).toHaveBeenCalledTimes(1);
  });

  it("AgentsDrawer shows only detected agents (no presets) and supports Review diff tab", async () => {
    const listMock = vi.spyOn(alphaApi, "terminalListRunning").mockResolvedValue([]);
    const diffMock = vi.spyOn(alphaApi, "repoWorkingDiff").mockResolvedValue({
      totalAdditions: 2,
      totalDeletions: 1,
      files: [
        {
          path: "src/main.rs",
          status: "modified",
          additions: 2,
          deletions: 1,
          lines: [
            { kind: "del", oldLine: 10, newLine: null, text: "old_line();" },
            { kind: "add", oldLine: null, newLine: 10, text: "new_line();" },
          ],
        },
      ],
    });
    const onLaunchAgent = vi.fn();
    const onOpenFile = vi.fn();
    const onChangeTab = vi.fn();
    const onOpenSystemTerminal = vi.fn();

    const { rerender } = render(
      <AgentsDrawer
        open
        tab="agents"
        status={{ ...MOCK_STATUS, changes: [{ path: "src/main.rs", status: "M" }] }}
        agents={[]}
        terminalMode="system"
        busy={false}
        onChangeTab={onChangeTab}
        onClose={vi.fn()}
        onRescanAgents={vi.fn().mockResolvedValue(undefined)}
        onLaunchAgent={onLaunchAgent}
        onOpenSystemTerminal={onOpenSystemTerminal}
        onToggleTerminal={vi.fn()}
        onOpenAgentSettings={vi.fn()}
        onOpenFile={onOpenFile}
        onCommitSnapshot={vi.fn().mockResolvedValue(undefined)}
        onError={vi.fn()}
      />
    );

    expect(screen.getByText("No coding agents found")).toBeInTheDocument();
    expect(screen.queryByText("Antigravity CLI")).not.toBeInTheDocument();
    expect(screen.queryByText("Claude Code")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Open System Terminal/i }));
    expect(onOpenSystemTerminal).toHaveBeenCalledTimes(1);

    rerender(
      <AgentsDrawer
        open
        tab="review"
        status={{ ...MOCK_STATUS, changes: [{ path: "src/main.rs", status: "M" }] }}
        agents={[
          {
            id: "codex",
            name: "Codex CLI",
            command: "codex",
            args: [],
            installed: true,
            resolvedPath: "/opt/homebrew/bin/codex",
            installHint: "",
            builtin: false,
          },
        ]}
        busy={false}
        onChangeTab={onChangeTab}
        onClose={vi.fn()}
        onRescanAgents={vi.fn().mockResolvedValue(undefined)}
        onLaunchAgent={onLaunchAgent}
        onToggleTerminal={vi.fn()}
        onOpenAgentSettings={vi.fn()}
        onOpenFile={onOpenFile}
        onCommitSnapshot={vi.fn().mockResolvedValue(undefined)}
        onError={vi.fn()}
      />
    );

    await waitFor(() => {
      expect(screen.getByText("src/main.rs")).toBeInTheDocument();
      expect(screen.getByText("new_line();")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: "Open" }));
    expect(onOpenFile).toHaveBeenCalledWith("src/main.rs");

    listMock.mockRestore();
    diffMock.mockRestore();
  });

  it("UnlockScreen and SettingsPage expose repo removal while Team view does not", async () => {
    const onRemoveProject = vi.fn().mockResolvedValue(undefined);
    render(
      <UnlockScreen
        recentPaths={[]}
        projects={[
          {
            projectIdHex: "c".repeat(64),
            name: "demo-repo",
            localPath: "/tmp/demo-repo",
            role: "Owner",
            peerNodeIds: [],
            branches: ["main"],
            updatedAt: 1,
          },
        ]}
        identity={{ hasIdentity: true, nodeId: "alpha-id:" + "d".repeat(64) }}
        busy={false}
        onUnlock={vi.fn()}
        onInit={vi.fn()}
        onJoin={vi.fn()}
        onCreateIdentity={vi.fn()}
        onOpenIdentitySettings={vi.fn()}
        onOpenSettings={vi.fn()}
        onRemoveProject={onRemoveProject}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: "Remove demo-repo from projects" }));
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "Remove Repository" }));
    await waitFor(() => {
      expect(onRemoveProject).toHaveBeenCalledWith("/tmp/demo-repo", "demo-repo", true);
    });

    const onLeaveAndRemoveRepo = vi.fn().mockResolvedValue(undefined);
    render(
      <SettingsPage
        open
        initialSection="general"
        settings={DEFAULT_SETTINGS}
        keybindings={{}}
        sidebarMode="full"
        status={MOCK_STATUS}
        identity={{ nodeId: "alpha-id:me", exists: true }}
        onChange={vi.fn()}
        onChangeKeybindings={vi.fn()}
        onChangeSidebarMode={vi.fn()}
        onIdentityChanged={vi.fn().mockResolvedValue(undefined)}
        onLeaveAndRemoveRepo={onLeaveAndRemoveRepo}
        onCopy={vi.fn()}
        onClose={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: /Remove & Leave/i }));
    fireEvent.keyDown(window, { key: "Enter" });
    await waitFor(() => {
      expect(onLeaveAndRemoveRepo).toHaveBeenCalledWith(true, false);
    });

    render(
      <GovernanceAuditView
        crs={[]}
        branches={[]}
        audit={{ recordCount: 0, verified: true, records: [] }}
        policy={{
          version: 1,
          myNodeId: "alpha-id:me",
          myRole: "Owner",
          members: [
            {
              nodeId: "alpha-id:me",
              displayName: "Me",
              role: "Owner",
              teams: [],
              branchScopes: [],
            },
          ],
          teams: [],
          branchRules: [],
        }}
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

    expect(
      screen.queryByRole("button", { name: /Remove Myself & Delete from Project/i })
    ).not.toBeInTheDocument();
  });

  it("UnlockScreen never unlocks on project row click and waits for Open Repository", async () => {
    const wrappedMock = vi.spyOn(alphaApi, "repoIsIdentityWrapped").mockResolvedValue(true);
    const onUnlock = vi.fn().mockRejectedValue(new Error("Authentication failed"));
    render(
      <UnlockScreen
        recentPaths={[]}
        projects={[
          {
            projectIdHex: "e".repeat(64),
            name: "guarded-repo",
            localPath: "/tmp/guarded-repo",
            role: "Owner",
            peerNodeIds: [],
            branches: ["main"],
            updatedAt: 1,
          },
        ]}
        identity={{ hasIdentity: true, nodeId: "alpha-id:" + "f".repeat(64) }}
        busy={false}
        onUnlock={onUnlock}
        onInit={vi.fn()}
        onJoin={vi.fn()}
        onCreateIdentity={vi.fn()}
        onOpenIdentitySettings={vi.fn()}
        onOpenSettings={vi.fn()}
      />
    );

    fireEvent.click(screen.getByText("guarded-repo"));
    expect(onUnlock).not.toHaveBeenCalled();

    await waitFor(() => expect(wrappedMock).toHaveBeenCalledWith("/tmp/guarded-repo"));
    fireEvent.click(screen.getByRole("button", { name: "Open Repository" }));
    await waitFor(() => expect(onUnlock).toHaveBeenCalledWith("/tmp/guarded-repo", ""));
    wrappedMock.mockRestore();
  });

  it("confirmation dialogs confirm on Enter key without leaking Enter to underlying listeners", async () => {
    const onConfirmModal = vi.fn();
    const leakedSpy = vi.fn();
    const { unmount } = render(
      <Modal open title="Confirm Action" onClose={vi.fn()} onConfirm={onConfirmModal}>
        Proceed?
      </Modal>
    );
    window.addEventListener("keydown", leakedSpy);
    fireEvent.keyDown(window, { key: "Enter" });
    window.removeEventListener("keydown", leakedSpy);
    expect(onConfirmModal).toHaveBeenCalledTimes(1);
    expect(leakedSpy).not.toHaveBeenCalled();
    unmount();

    const onRemoveProject = vi.fn().mockResolvedValue(undefined);
    render(
      <UnlockScreen
        recentPaths={[]}
        projects={[
          {
            projectIdHex: "a".repeat(64),
            name: "enter-repo",
            localPath: "/tmp/enter-repo",
            role: "Owner",
            peerNodeIds: [],
            branches: ["main"],
            updatedAt: 1,
          },
        ]}
        identity={{ hasIdentity: true, nodeId: "alpha-id:" + "b".repeat(64) }}
        busy={false}
        onUnlock={vi.fn()}
        onInit={vi.fn()}
        onJoin={vi.fn()}
        onCreateIdentity={vi.fn()}
        onOpenIdentitySettings={vi.fn()}
        onOpenSettings={vi.fn()}
        onRemoveProject={onRemoveProject}
      />
    );
    fireEvent.click(screen.getByRole("button", { name: "Remove enter-repo from projects" }));
    fireEvent.keyDown(window, { key: "Enter" });
    await waitFor(() => {
      expect(onRemoveProject).toHaveBeenCalledWith("/tmp/enter-repo", "enter-repo", false);
    });
  });
});
