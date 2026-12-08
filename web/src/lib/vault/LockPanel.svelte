<script lang="ts">
  import { Button } from '#lib/brand/index.ts';
  import Icon from '#lib/components/Icon.svelte';
  import { t } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';
  import type { VaultStatus } from './api.ts';
  import { shortDate } from './util.ts';

  const p: { status: VaultStatus; onclose: () => void } = $props();

  let dialog: HTMLDialogElement;
  const id = $props.id();
  const titleId = `${id}-title`;

  onMount(() => dialog.showModal());

  const title = $derived(
    p.status.state === 'unlocked'
      ? t('vault.lockPanel.titleOk')
      : p.status.state === 'sealed'
        ? t('vault.lockPanel.titleSealed')
        : p.status.state === 'needs_recovery_kit'
          ? t('vault.lockPanel.titleKit')
          : t('vault.lockPanel.titleNotSetUp')
  );
</script>

<dialog class="modal" bind:this={dialog} aria-labelledby={titleId} onclose={p.onclose}>
  <h2 id={titleId}>
    {#if p.status.state === 'unlocked'}<Icon name="lock_open" />{:else}<Icon name="lock" />{/if}
    {title}
  </h2>

  <section>
    <h3>{t('vault.lockPanel.restart')}</h3>
    <div class="mode">
      <b>{t('vault.lockPanel.auto')}</b>
      <span class="tag">{t('vault.lockPanel.default')}</span>
      <p class="muted">{t('vault.lockPanel.autoBody')}</p>
    </div>
  </section>

  <div class="row">
    <Icon name="verified_user" />
    <div>
      <h3>{t('vault.lockPanel.protects')}</h3>
      <p class="muted">{t('vault.lockPanel.protectsBody')}</p>
    </div>
  </div>
  <div class="row">
    <Icon name="warning" />
    <div>
      <h3>{t('vault.lockPanel.doesnt')}</h3>
      <p class="muted">{t('vault.lockPanel.doesntBody')}</p>
    </div>
  </div>
  <div class="row">
    <Icon name="key" />
    <div>
      <h3>{t('vault.lockPanel.kit')}</h3>
      <p class="muted">
        {p.status.recovery_kit_at
          ? t('vault.lockPanel.kitAt', { date: shortDate(p.status.recovery_kit_at) })
          : t('vault.lockPanel.kitNone')}
      </p>
    </div>
  </div>

  <div class="actions">
    <Button variant="ghost" onclick={() => dialog.close()}>{t('vault.lockPanel.close')}</Button>
  </div>
</dialog>

<style>
  dialog.modal {
    width: min(560px, calc(100vw - 32px));
  }
  h2 {
    display: flex;
    align-items: center;
    gap: var(--b-s3);
  }
  h3 {
    margin: 0 0 var(--b-s1);
    font-size: var(--b-t-md);
    font-weight: 500;
  }
  p {
    margin: 0;
    font-size: var(--b-t-sm);
  }
  .mode {
    padding: var(--b-s3);
    border-radius: var(--b-r-ctl);
    background: var(--b-accent-soft);
  }
  .row {
    display: flex;
    gap: var(--b-s3);
    align-items: flex-start;
  }
  .tag {
    margin-left: var(--b-s2);
    font-size: var(--b-t-xs);
    color: var(--on-surface-variant);
  }
</style>
