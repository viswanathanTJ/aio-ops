import { render, within } from "@testing-library/svelte";
import { describe, expect, it } from "vitest";
import { en } from "#lib/i18n/en.ts";
import { CodeGrid, Progress, SuccessCheck } from "./index.ts";

// M0d-4 relaxes the dashboard "only the announcer has a style attribute" check for
// elements marked data-brand-dynamic, so every styled element must carry the marker.
function unmarkedStyled(root: HTMLElement) {
  return [...root.querySelectorAll<HTMLElement>("[style]")].filter((el) => !el.hasAttribute("data-brand-dynamic"));
}

describe("data-brand-dynamic", () => {
  it("progress_codegrid_successcheck_mark_every_styled_element", async () => {
    const { container: a } = render(Progress, { value: 2, max: 5, label: "Step 2 of 5" });
    const { container: b } = render(CodeGrid, { codes: ["AAAA-1111", "BBBB-2222"] });
    const { container: c } = render(SuccessCheck, {});
    await Promise.resolve();
    for (const root of [a, b, c]) {
      expect(root.querySelectorAll("[style]").length).toBeGreaterThan(0);
      expect(unmarkedStyled(root)).toEqual([]);
    }
  });
});

describe("CodeGrid", () => {
  it("is a named list of codes", async () => {
    const { getByRole, unmount } = render(CodeGrid, { codes: ["AAAA-1111", "BBBB-2222"] });
    const list = getByRole("list", { name: en["access.brand.codesLabel"] });
    const items = within(list).getAllByRole("listitem");
    expect(items.map((el) => el.textContent)).toEqual(["AAAA-1111", "BBBB-2222"]);
    for (const el of items) expect(el).toHaveAttribute("data-brand-dynamic");
    unmount();
    const custom = render(CodeGrid, { codes: ["CCCC-3333"], label: "Backup codes" });
    expect(custom.getByRole("list", { name: "Backup codes" })).toBeInTheDocument();
  });
});
