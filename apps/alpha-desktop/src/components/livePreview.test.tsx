import "@testing-library/jest-dom/vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LivePreviewPane } from "./LivePreviewPane";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("LivePreviewPane", () => {
  it("renders HTML and CSS strictly inside <iframe sandbox='allow-scripts'> without allow-same-origin", () => {
    const { rerender } = render(
      <LivePreviewPane
        relPath="index.html"
        source="<h1>Hello</h1><script>window.x=1</script>"
        onClose={vi.fn()}
      />
    );
    const htmlFrame = screen.getByTitle("Live preview for index.html") as HTMLIFrameElement;
    expect(htmlFrame.getAttribute("sandbox")).toBe("allow-scripts");
    expect(htmlFrame.getAttribute("sandbox")).not.toContain("allow-same-origin");
    expect(htmlFrame.getAttribute("srcdoc")).toContain("default-src 'none'");

    rerender(
      <LivePreviewPane
        relPath="styles.css"
        source="body { color: red; }"
        onClose={vi.fn()}
      />
    );
    const cssFrame = screen.getByTitle("Live preview for styles.css") as HTMLIFrameElement;
    expect(cssFrame.getAttribute("sandbox")).toBe("allow-scripts");
    expect(cssFrame.getAttribute("sandbox")).not.toContain("allow-same-origin");
    expect(cssFrame.getAttribute("srcdoc")).toContain("body { color: red; }");
  });

  it("debounces live updates by 300ms and supports manual refresh & close", () => {
    vi.useFakeTimers();
    const onClose = vi.fn();
    const { rerender } = render(
      <LivePreviewPane relPath="notes.md" source="# Initial" onClose={onClose} />
    );
    expect(screen.getByText("Initial")).toBeInTheDocument();

    rerender(<LivePreviewPane relPath="notes.md" source="# Updated" onClose={onClose} />);
    expect(screen.getByText("Initial")).toBeInTheDocument();

    act(() => {
      vi.advanceTimersByTime(310);
    });
    expect(screen.getByText("Updated")).toBeInTheDocument();

    rerender(<LivePreviewPane relPath="notes.md" source="# Instant" onClose={onClose} />);
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(screen.getByText("Instant")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Close Live Preview" }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("shows explicit empty and unsupported file states", () => {
    const { rerender } = render(
      <LivePreviewPane relPath={null} source="" onClose={vi.fn()} />
    );
    expect(screen.getByText("No file open")).toBeInTheDocument();

    rerender(<LivePreviewPane relPath="src/main.rs" source="fn main() {}" onClose={vi.fn()} />);
    expect(screen.getByText("Preview unavailable for this file type")).toBeInTheDocument();
  });
});
