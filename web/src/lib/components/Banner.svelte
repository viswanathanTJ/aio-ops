<script lang="ts">
  import { resolve } from '$app/paths';
  import { t } from '#lib/i18n/en.ts';
  import Icon from './Icon.svelte';

  let {
    kind,
    message,
    link,
    ondismiss
  }: {
    kind: 'warning' | 'error' | 'info';
    message: string;
    /** An optional link after the message. */
    link?: { href: '/(app)/security'; label: string };
    /** Shows a dismiss button when given. */
    ondismiss?: () => void;
  } = $props();
</script>

<div class="banner {kind}" role={kind === 'error' ? 'alert' : 'status'}>
  {#if kind === 'error'}
    <Icon name="error" fill />
  {:else if kind === 'info'}
    <Icon name="info" fill />
  {:else}
    <Icon name="warning" fill />
  {/if}
  <p>{message}</p>
  {#if link}<a href={resolve(link.href)}>{link.label}</a>{/if}
  {#if ondismiss}
    <button type="button" class="icon-btn" aria-label={t('banner.dismiss')} onclick={ondismiss}>
      <Icon name="close" />
    </button>
  {/if}
</div>

<style>
  .banner {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 16px;
    border-radius: var(--r-m);
  }
  .banner p {
    margin: 0;
    font-weight: 500;
  }
  .banner a {
    color: inherit;
    font-weight: 500;
    text-decoration: underline;
  }
  .banner .icon-btn {
    margin-left: auto;
    color: inherit;
  }
  .error {
    background: var(--error-container);
    color: var(--on-error-container);
  }
  .warning {
    background: color-mix(in srgb, var(--warning) 22%, var(--surface));
    color: var(--on-surface);
    border: 1px solid var(--warning);
  }
  .warning :global(.ms) {
    color: var(--warning);
  }
  .info {
    background: var(--secondary-container);
    color: var(--on-secondary-container);
  }
</style>
