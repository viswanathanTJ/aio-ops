<script lang="ts">
  import Icon from './Icon.svelte';

  let { kind, message }: { kind: 'warning' | 'error'; message: string } = $props();
</script>

<div class="banner {kind}" role={kind === 'error' ? 'alert' : 'status'}>
  {#if kind === 'error'}
    <Icon name="error" fill />
  {:else}
    <Icon name="warning" fill />
  {/if}
  <p>{message}</p>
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
</style>
