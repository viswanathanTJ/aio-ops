import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { en } from "#lib/i18n/en.ts";
import { CopyLine, Kv, OptionGroup, Progress, Toaster } from "./index.ts";
import StepsHarness from "./StepsHarness.test.svelte";
import { hideToast, toast, toasts } from "./toast.svelte.ts";

afterEach(() => {
  hideToast();
  toasts.current = null;
  vi.useRealTimers();
});

describe("brand composites", () => {
  it("steps_shows_only_current", async () => {
    const { container } = render(StepsHarness, {
      current: "b",
      direction: "forward",
    });
    await waitFor(() => {
      expect(container.querySelector('[data-step="a"]')).toHaveAttribute("hidden");
    });
    const b = container.querySelector('[data-step="b"]')!;
    expect(b).not.toHaveAttribute("hidden");
    expect(b).toHaveClass("b-step-on");
  });

  it("steps_back_direction_class", async () => {
    const { container } = render(StepsHarness, {
      current: "a",
      direction: "back",
    });
    await waitFor(() => {
      expect(container.querySelector('[data-step="a"]')).toHaveClass(
        "b-step-on",
        "b-step-back",
      );
    });
  });

  it("progress_sets_aria_and_scale_var", async () => {
    render(Progress, { value: 2, max: 5, label: "Step 2 of 5" });
    const bar = screen.getByRole("progressbar");
    expect(bar).toHaveAttribute("aria-valuenow", "2");
    expect(bar).toHaveAttribute("aria-valuemax", "5");
    expect(bar).toHaveAttribute("aria-valuemin", "0");
    await waitFor(() => {
      expect(bar.style.getPropertyValue("--p")).toBe("0.4");
    });
  });

  it("option_group_arrow_keys_change_value", async () => {
    render(OptionGroup<"a" | "b" | "c">, {
      label: "Pick",
      options: [
        { value: "a", title: "A" },
        { value: "b", title: "B" },
        { value: "c", title: "C" },
      ],
      value: "a",
    });
    const radios = screen.getAllByRole("radio");
    expect(screen.getByRole("radiogroup")).toHaveAttribute("aria-label", "Pick");
    expect(radios.map((r) => r.tabIndex)).toEqual([0, -1, -1]);
    radios[0].focus();
    await fireEvent.keyDown(radios[0], { key: "ArrowRight" });
    await waitFor(() => {
      expect(radios[1]).toHaveAttribute("aria-checked", "true");
    });
    expect(document.activeElement).toBe(radios[1]);
    expect(radios.map((r) => r.tabIndex)).toEqual([-1, 0, -1]);
    await fireEvent.keyDown(radios[1], { key: "ArrowLeft" });
    await fireEvent.keyDown(radios[0], { key: "ArrowLeft" });
    await waitFor(() => {
      expect(radios[2]).toHaveAttribute("aria-checked", "true");
    });
    await fireEvent.keyDown(radios[2], { key: "Home" });
    await waitFor(() => {
      expect(radios[0]).toHaveAttribute("aria-checked", "true");
    });
  });

  it("copyline_writes_clipboard_and_toasts", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });
    render(Toaster);
    render(CopyLine, { label: "Token", value: "abc123", copiedMsg: "Copied!" });
    await fireEvent.click(screen.getByRole("button", { name: "Copy Token" }));
    expect(writeText).toHaveBeenCalledWith("abc123");
    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Copied!");
    });
  });

  it("copyline_clipboard_failure_toasts_copy_failed", async () => {
    const writeText = vi.fn().mockRejectedValue(new Error("denied"));
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });
    render(Toaster);
    render(CopyLine, { label: "Token", value: "abc123", copiedMsg: "Copied!" });
    await fireEvent.click(screen.getByRole("button", { name: "Copy Token" }));
    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(en["access.brand.copyFailed"]);
    });
    expect(screen.getByRole("status")).not.toHaveTextContent("Copied!");
  });

  it("kv_renders_duplicate_labels", () => {
    const { container } = render(Kv, {
      rows: [
        ["Host", "ops.example.com"],
        ["Host", "203.0.113.10", true],
      ],
    });
    expect(container.querySelectorAll("dt")).toHaveLength(2);
    const dds = container.querySelectorAll("dd");
    expect(dds[1]).toHaveTextContent("203.0.113.10");
    expect(dds[1]).toHaveClass("mono");
  });

  it("toast_action_runs_callback", async () => {
    const run = vi.fn();
    render(Toaster);
    toast("Deleted", { label: "Undo", run });
    const btn = await screen.findByRole("button", { name: "Undo" });
    await fireEvent.click(btn);
    expect(run).toHaveBeenCalledOnce();
    await waitFor(() => {
      expect(toasts.current?.open ?? false).toBe(false);
    });
  });

  it("toast_auto_hides_after_timeout", () => {
    vi.useFakeTimers();
    toast("Hi");
    expect(toasts.current?.open).toBe(true);
    vi.advanceTimersByTime(4001);
    expect(toasts.current?.open).toBe(false);
    toast("Hi", { label: "Undo", run: () => {} });
    vi.advanceTimersByTime(4001);
    expect(toasts.current?.open).toBe(true);
    vi.advanceTimersByTime(4000);
    expect(toasts.current?.open).toBe(false);
  });
});
