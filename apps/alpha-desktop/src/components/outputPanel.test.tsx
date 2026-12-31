import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { OutputPanel } from "./OutputPanel";
import { alphaApi } from "../api/tauri";

const listeners = new Map<string, (ev: { payload: unknown }) => void>();

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (eventName: string, cb: (ev: { payload: unknown }) => void) => {
    listeners.set(eventName, cb);
    return () => {
      listeners.delete(eventName);
    };
  }),
}));

afterEach(() => {
  cleanup();
  listeners.clear();
  vi.restoreAllMocks();
});

describe("OutputPanel", () => {
  it("never auto-runs on mount, runs only on Run click, streams plain text, and cancels", async () => {
    vi.spyOn(alphaApi, "runnerListPresets").mockResolvedValue([
      {
        id: "python",
        label: "Python 3 File",
        program: "python3",
        requiresFile: true,
        description: "Run python",
      },
    ]);
    const startMock = vi
      .spyOn(alphaApi, "runnerStart")
      .mockResolvedValue({ runId: "run-42", presetId: "python" });
    const cancelMock = vi.spyOn(alphaApi, "runnerCancel").mockResolvedValue(true);

    render(
      <OutputPanel open editingPath="hello.py" runNonce={0} onClose={vi.fn()} onError={vi.fn()} />
    );

    expect(startMock).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Run" }));
    await waitFor(() => expect(startMock).toHaveBeenCalledWith("python", "hello.py"));

    listeners.get("alpha://runner-output")?.({
      payload: {
        runId: "run-42",
        stream: "stdout",
        text: "\x1b[32mhello\x1b[0m\n",
        truncated: false,
      },
    });
    await waitFor(() => expect(screen.getByText("hello")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(cancelMock).toHaveBeenCalledWith("run-42"));

    listeners.get("alpha://runner-exit")?.({
      payload: {
        runId: "run-42",
        status: "cancelled",
        exitCode: null,
        elapsedMs: 120,
        truncated: false,
      },
    });
    await waitFor(() => expect(screen.getByText(/Cancelled · 120ms/)).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(screen.queryByText("hello")).not.toBeInTheDocument();
  });

  it("surfaces backend runner error codes visibly", async () => {
    vi.spyOn(alphaApi, "runnerListPresets").mockResolvedValue([
      {
        id: "rust-test",
        label: "Cargo Test",
        program: "cargo",
        requiresFile: false,
        description: "Run cargo test",
      },
    ]);
    vi.spyOn(alphaApi, "runnerStart").mockRejectedValue({
      code: "ALPHA-E-RUN-004",
      message: "ALPHA-E-RUN-004: toolchain `cargo` was not found on PATH",
    });

    render(
      <OutputPanel open editingPath="main.rs" runNonce={0} onClose={vi.fn()} onError={vi.fn()} />
    );

    fireEvent.click(screen.getByRole("button", { name: "Run" }));
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("ALPHA-E-RUN-004");
    });
  });
});
