<!-- The heading block of a pre-login screen (setup, sign-in): optional badge, title, one-line sub. -->
<script lang="ts">
  import type { Snippet } from 'svelte';

  const p: { title: string; sub?: string; left?: boolean; xl?: boolean; children?: Snippet } = $props();
</script>

<div class="head" class:left={p.left}>
  {#if p.children}{@render p.children()}{/if}
  <!-- tabindex -1: the page moves focus here when the screen changes. -->
  <h1 class="title" class:xl={p.xl} tabindex="-1">{p.title}</h1>
  {#if p.sub}<p class="sub">{p.sub}</p>{/if}
</div>

<style>
  .head {
    display: flex;
    flex-direction: column;
    gap: var(--b-s2);
    text-align: center;
  }
  .head.left {
    text-align: left;
  }
  .title {
    font-size: var(--b-t-xl);
    font-weight: 600;
    letter-spacing: -0.02em;
    line-height: 1.15;
    margin: 0;
    overflow-wrap: anywhere;
  }
  .title:focus {
    outline: 0;
  }
  .title.xl {
    font-size: var(--b-t-2xl);
  }
  .sub {
    font-size: var(--b-t-md);
    color: var(--b-ink-2);
    margin: 0;
  }
  @media (max-width: 480px) {
    .title {
      font-size: 24px;
    }
    .title.xl {
      font-size: 32px;
    }
  }
</style>
