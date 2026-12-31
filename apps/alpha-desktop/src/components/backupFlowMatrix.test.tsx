import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { BackupFlowMatrix } from "./BackupFlowMatrix";
import { ReplicasSyncView } from "./ReplicasSyncView";
import { alphaApi } from "../api/tauri";
import type { BackupTopologyStatus } from "../types/alpha";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const MOCK_TOPOLOGY: BackupTopologyStatus = {
  generatedMs: 1_700_000_600_000,
  durability: {
    state: "SingleCopyAmber",
    exitCode: 9,
    rMin: 2,
    eligibleReplicas: 0,
    singleCopyRiskAccepted: true,
    label: "Local only",
  },
  localVaultBytes: 4096,
  snapshotCount: 4,
  objectCount: 12,
  chunkCount: 20,
  nodes: [
    {
      nodeId: "aaaaaaaaaaaaaaaa",
      label: "This Device",
      roleGroup: "authority",
      failureDomain: "local",
      health: "healthy",
      heartbeatState: "live",
      lastSeenMs: 1_700_000_600_000,
      usedBytes: 4096,
      capacityBytes: null,
      coveragePct: 100,
      pinned: true,
      hasUrl: true,
    },
    {
      nodeId: "bbbbbbbbbbbbbbbb",
      label: "node-eu-1",
      roleGroup: "unknown",
      failureDomain: "eu-west-1",
      health: "stale",
      heartbeatState: "stale",
      lastSeenMs: 1_700_000_000_000,
      usedBytes: null,
      capacityBytes: null,
      coveragePct: null,
      pinned: false,
      hasUrl: true,
    },
    {
      nodeId: "cccccccccccccccc",
      label: "unverified-peer",
      roleGroup: "unknown",
      failureDomain: "us-east-1",
      health: "unknown",
      heartbeatState: "unknown",
      lastSeenMs: null,
      usedBytes: null,
      capacityBytes: null,
      coveragePct: null,
      pinned: false,
      hasUrl: false,
    },
  ],
};

describe("Backups Node Flow Matrix", () => {
  it("defaults ReplicasSyncView to List and toggles into Topology / Flow", async () => {
    const topoSpy = vi.spyOn(alphaApi, "backupTopologyStatus").mockResolvedValue(MOCK_TOPOLOGY);

    render(
      <ReplicasSyncView
        durability={MOCK_TOPOLOGY.durability}
        nodes={[
          {
            nodeId: "bbbbbbbbbbbbbbbb",
            nodeIdShort: "node-eu-1",
            failureDomain: "eu-west-1",
            status: "Remote",
            url: "https://replica.example.invalid",
          },
        ]}
        lastSync={null}
        p2pTicket={null}
        busy={false}
        onAddReplica={vi.fn().mockResolvedValue(undefined)}
        onVerifyReplicas={vi.fn().mockResolvedValue(undefined)}
        onPush={vi.fn().mockResolvedValue(undefined)}
        onPull={vi.fn().mockResolvedValue(undefined)}
        onReconcile={vi.fn().mockResolvedValue(undefined)}
        onCopy={vi.fn()}
      />
    );

    expect(screen.getByText("Backup Servers")).toBeInTheDocument();
    expect(screen.queryByText("Node Flow Matrix")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Topology / Flow" }));
    await waitFor(() => expect(topoSpy).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByText("Node Flow Matrix")).toBeInTheDocument());
  });

  it("renders stale and unknown heartbeat states honestly and updates inspector on tile click", () => {
    render(
      <BackupFlowMatrix
        topology={MOCK_TOPOLOGY}
        loading={false}
        onRefresh={vi.fn()}
        onCheckBackups={vi.fn()}
        onCopy={vi.fn()}
      />
    );

    expect(screen.getAllByText("4.0 KB").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Stale \(10m ago\)/)).toBeInTheDocument();
    expect(screen.getByText(/Unknown \(no receipt\)/)).toBeInTheDocument();
    expect(screen.getByText("Node Inspector · This Device")).toBeInTheDocument();

    fireEvent.click(screen.getByText("node-eu-1"));
    expect(screen.getByText("Node Inspector · node-eu-1")).toBeInTheDocument();
  });
});
