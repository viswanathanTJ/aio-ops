import { createRawSnippet } from "svelte";
import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { describe, expect, it, vi } from "vitest";
import { en } from "#lib/i18n/en.ts";
import { Button, Field, Mark, Note } from "./index.ts";

const text = (t: string) =>
  createRawSnippet(() => ({ render: () => `<span>${t}</span>` }));

describe("brand primitives", () => {
  it("button_busy_is_disabled_and_aria_busy", () => {
    render(Button, { busy: true, children: text("Save") });
    const b = screen.getByRole("button");
    expect(b).toBeDisabled();
    expect(b).toHaveAttribute("aria-busy", "true");
    expect(b.textContent).toContain("progress_activity");
  });

  it("button_with_href_renders_anchor", () => {
    render(Button, { href: "/go", children: text("Go") });
    const a = screen.getByRole("link");
    expect(a.tagName).toBe("A");
    expect(a).toHaveAttribute("href", "/go");
  });

  it("button_anchor_disabled_drops_href", () => {
    const { container } = render(Button, {
      href: "/go",
      disabled: true,
      children: text("Go"),
    });
    const a = container.querySelector("a")!;
    expect(a).not.toHaveAttribute("href");
    expect(a).toHaveAttribute("aria-disabled", "true");
  });

  it("note_bad_has_role_alert", () => {
    render(Note, { kind: "bad", children: text("Nope") });
    expect(screen.getByRole("alert")).toBeInTheDocument();
  });

  it("note_ok_has_role_status", () => {
    render(Note, { kind: "ok", children: text("Done") });
    expect(screen.getByRole("status")).toBeInTheDocument();
  });

  it("field_links_hint_and_error", async () => {
    const input = createRawSnippet(() => ({
      render: () => `<input id="email" />`,
    }));
    render(Field, {
      id: "email",
      label: "Email",
      hint: "We never share it",
      error: "Invalid",
      children: input,
    });
    const el = screen.getByLabelText("Email");
    await waitFor(() => {
      const d = el.getAttribute("aria-describedby") ?? "";
      expect(d).toContain("email-hint");
      expect(d).toContain("email-err");
    });
    expect(el).toHaveAttribute("aria-invalid", "true");
    expect(document.getElementById("email-hint")).toHaveTextContent(
      "We never share it",
    );
  });

  it("field_optional_label_uses_i18n", () => {
    const input = createRawSnippet(() => ({
      render: () => `<input id="nick" />`,
    }));
    const { container } = render(Field, {
      id: "nick",
      label: "Nickname",
      optional: true,
      children: input,
    });
    expect(container.querySelector("label em")).toHaveTextContent(
      en["access.brand.optional"],
    );
  });

  it("two_marks_have_unique_gradient_ids", () => {
    const { container } = render(Mark);
    const second = render(Mark);
    const ids = [
      ...container.querySelectorAll("linearGradient"),
      ...second.container.querySelectorAll("linearGradient"),
    ].map((g) => g.id);
    expect(ids).toHaveLength(2);
    expect(ids[0]).not.toBe(ids[1]);
    expect(ids[0]).not.toBe("");
  });

  it("button_onclick_not_called_when_busy_or_inert", async () => {
    const onclick = vi.fn();
    const a = render(Button, { busy: true, onclick, children: text("A") });
    await fireEvent.click(a.getByRole("button"));
    const b = render(Button, {
      href: "/x",
      disabled: true,
      onclick,
      children: text("B"),
    });
    await fireEvent.click(b.getByRole("link"));
    expect(onclick).not.toHaveBeenCalled();
    const c = render(Button, { onclick, children: text("C") });
    await fireEvent.click(c.getByRole("button", { name: "C" }));
    expect(onclick).toHaveBeenCalledTimes(1);
  });

  describe("field wiring", () => {
    const inputSnippet = (attrs = "") =>
      createRawSnippet(() => ({
        render: () => `<input id="f" ${attrs} />`,
      }));

    it("field_id_change_cleans_old_element", async () => {
      const two = createRawSnippet(() => ({
        render: () => `<div><input id="a" /><input id="b" /></div>`,
      }));
      const r = render(Field, {
        id: "a",
        label: "L",
        hint: "h",
        children: two,
      });
      const a = r.container.querySelector("#a")!;
      await waitFor(() =>
        expect(a).toHaveAttribute("aria-describedby", "a-hint"),
      );
      await r.rerender({ id: "b", label: "L", hint: "h", children: two });
      await waitFor(() =>
        expect(r.container.querySelector("#b")).toHaveAttribute(
          "aria-describedby",
          "b-hint",
        ),
      );
      expect(a).not.toHaveAttribute("aria-describedby");
    });

    it("field_hint_and_error_removal_clears_attrs", async () => {
      const kids = inputSnippet();
      const r = render(Field, {
        id: "f",
        label: "L",
        hint: "h",
        error: "e",
        children: kids,
      });
      const el = r.container.querySelector("#f")!;
      await waitFor(() => expect(el).toHaveAttribute("aria-invalid", "true"));
      await r.rerender({
        id: "f",
        label: "L",
        hint: undefined,
        error: undefined,
        children: kids,
      });
      await waitFor(() => expect(el).not.toHaveAttribute("aria-describedby"));
      expect(el).not.toHaveAttribute("aria-invalid");
    });

    it("field_preserves_existing_describedby", async () => {
      const kids = inputSnippet('aria-describedby="ext"');
      const r = render(Field, {
        id: "f",
        label: "L",
        hint: "h",
        children: kids,
      });
      const el = r.container.querySelector("#f")!;
      await waitFor(() =>
        expect(el.getAttribute("aria-describedby")).toBe("ext f-hint"),
      );
      await r.rerender({
        id: "f",
        label: "L",
        hint: undefined,
        error: undefined,
        children: kids,
      });
      await waitFor(() =>
        expect(el.getAttribute("aria-describedby")).toBe("ext"),
      );
      r.unmount();
      expect(el.getAttribute("aria-describedby")).toBe("ext");
    });

    it("field_wires_late_mounted_input", async () => {
      const r = render(Field, {
        id: "f",
        label: "L",
        hint: "h",
        children: createRawSnippet(() => ({
          render: () => `<div id="slot"></div>`,
        })),
      });
      r.container
        .querySelector("#slot")!
        .insertAdjacentHTML("beforeend", '<input id="f" />');
      const el = r.container.querySelector("#f")!;
      await waitFor(() =>
        expect(el).toHaveAttribute("aria-describedby", "f-hint"),
      );
    });
  });
});
