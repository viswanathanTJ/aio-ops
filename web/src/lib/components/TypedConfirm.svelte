<script lang="ts">
  import { t } from '#lib/i18n/en.ts';
  import TextField from './TextField.svelte';

  let {
    expected,
    label,
    onconfirm
  }: { expected: string; label: string; onconfirm: () => void } = $props();

  let typed = $state('');
  const matches = $derived(typed === expected);

  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (matches) onconfirm();
  }
</script>

<form onsubmit={submit}>
  <TextField {label} autocomplete="off" bind:value={typed} focusOnMount />
  <button type="submit" class="btn filled" disabled={!matches}>{t('typed.confirm')}</button>
</form>

<style>
  form {
    display: flex;
    flex-direction: column;
    gap: 12px;
    align-items: flex-start;
  }
  form :global(.field) {
    align-self: stretch;
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
