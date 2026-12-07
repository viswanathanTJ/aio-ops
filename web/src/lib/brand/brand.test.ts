import { createRawSnippet } from "svelte";
import { render, screen, waitFor } from "@testing-library/svelte";
import { describe, expect, it } from "vitest";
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
});
