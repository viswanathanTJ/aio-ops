<script lang="ts">
  import type { Snippet } from "svelte";
  import { onMount } from "svelte";
  import Icon from "#lib/components/Icon.svelte";
  import { t } from "#lib/i18n/en.ts";
  import { initTheme, setTheme, type Theme } from "#lib/theme.ts";
  import Mark from "./Mark.svelte";

  const p: {
    wide?: boolean;
    foot?: Snippet;
    children: Snippet;
  } = $props();

  let theme = $state<Theme>("dark");
  onMount(() => {
    theme = initTheme();
  });
  function toggle() {
    theme = theme === "dark" ? "light" : "dark";
    setTheme(theme);
  }
</script>

<div class="b-page">
  <div class="b-wrap" class:wide={p.wide}>
    <div class="b-top">
      <div class="b-brand">
        <Mark />
        <span>{t("app.name")}</span>
      </div>
      <button
        type="button"
        class="b-iconbtn"
        aria-label={theme === "dark"
          ? t("theme.toggle.toLight")
          : t("theme.toggle.toDark")}
        onclick={toggle}
      >
        {#if theme === "dark"}
          <Icon name="light_mode" />
        {:else}
          <Icon name="dark_mode" />
        {/if}
      </button>
    </div>
    <div class="b-card">
      {@render p.children()}
    </div>
    {#if p.foot}
      <div class="b-foot">{@render p.foot()}</div>
    {/if}
  </div>
</div>

<style>
  .b-page {
    min-height: 100dvh;
    box-sizing: border-box;
    font-family: var(--b-font);
    color: var(--b-ink);
    background:
      radial-gradient(
        900px 520px at 50% -10%,
        var(--b-bg-glow),
        transparent 70%
      ),
      var(--b-bg);
    font-size: var(--b-t-md);
    line-height: 1.5;
    display: grid;
    place-items: center;
    padding: max(var(--b-s5), env(safe-area-inset-top))
      max(var(--b-s5), env(safe-area-inset-right))
      max(var(--b-s5), env(safe-area-inset-bottom))
      max(var(--b-s5), env(safe-area-inset-left));
    -webkit-font-smoothing: antialiased;
  }
  .b-wrap {
    width: min(440px, 100%);
    display: flex;
    flex-direction: column;
    gap: var(--b-s5);
  }
  .b-wrap.wide {
    width: min(720px, 100%);
  }
  .b-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .b-brand {
    display: flex;
    align-items: center;
    gap: var(--b-s3);
    font-weight: 600;
    font-size: var(--b-t-lg);
    letter-spacing: -0.01em;
  }
  .b-iconbtn {
    width: 44px;
    height: 44px;
    border-radius: var(--b-r-pill);
    border: 0;
    background: transparent;
    color: var(--b-ink-2);
    display: grid;
    place-items: center;
    cursor: pointer;
    -webkit-tap-highlight-color: transparent;
    transition:
      transform var(--dur-1) var(--ease-out),
      opacity var(--dur-1) var(--ease-out);
  }
  .b-iconbtn:hover {
    background: var(--b-card-2);
  }
  .b-iconbtn:active {
    transform: scale(0.92);
  }
  .b-iconbtn:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
  .b-card {
    background: var(--b-card);
    border: 1px solid var(--b-line);
    border-radius: var(--b-r-card);
    padding: var(--b-s6);
    box-shadow: var(--b-shadow);
    display: flex;
    flex-direction: column;
    gap: var(--b-s5);
    overflow: hidden;
  }
  .b-foot {
    text-align: center;
    font-size: var(--b-t-xs);
    color: var(--b-ink-3);
  }
  @media (max-width: 480px) {
    .b-card {
      padding: var(--b-s5);
      border-radius: 20px;
    }
    .b-page {
      padding: max(var(--b-s4), env(safe-area-inset-top))
        max(var(--b-s4), env(safe-area-inset-right))
        max(var(--b-s4), env(safe-area-inset-bottom))
        max(var(--b-s4), env(safe-area-inset-left));
    }
  }
</style>
