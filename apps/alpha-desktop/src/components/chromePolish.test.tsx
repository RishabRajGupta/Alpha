import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Button, Tabs } from "./ui";

afterEach(() => {
  cleanup();
});

describe("Native UI control states & accessibility", () => {
  it("Button respects disabled and busy states and focuses cleanly", () => {
    const onClick = vi.fn();
    const { rerender } = render(
      <Button variant="primary" disabled aria-busy="true" onClick={onClick}>
        Pending…
      </Button>
    );
    const btn = screen.getByRole("button", { name: "Pending…" });
    expect(btn).toBeDisabled();
    expect(btn).toHaveAttribute("aria-busy", "true");
    fireEvent.click(btn);
    expect(onClick).not.toHaveBeenCalled();

    rerender(
      <Button variant="primary" onClick={onClick}>
        Ready
      </Button>
    );
    const readyBtn = screen.getByRole("button", { name: "Ready" });
    readyBtn.focus();
    expect(readyBtn).toHaveFocus();
    fireEvent.click(readyBtn);
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it("Tabs preserves ARIA selected and disabled tab semantics", () => {
    const onChange = vi.fn();
    render(
      <Tabs
        value="list"
        onChange={onChange}
        options={[
          { id: "list", label: "List" },
          { id: "topology", label: "Topology / Flow" },
          { id: "locked", label: "Locked", disabled: true },
        ]}
      />
    );
    const listTab = screen.getByRole("tab", { name: "List" });
    const topoTab = screen.getByRole("tab", { name: "Topology / Flow" });
    const lockedTab = screen.getByRole("tab", { name: "Locked" });

    expect(listTab).toHaveAttribute("aria-selected", "true");
    expect(topoTab).toHaveAttribute("aria-selected", "false");
    expect(lockedTab).toBeDisabled();

    fireEvent.click(topoTab);
    expect(onChange).toHaveBeenCalledWith("topology");
  });
});
