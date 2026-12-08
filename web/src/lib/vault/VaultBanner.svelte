<script lang="ts">
  import { Button, CopyLine, Note } from '#lib/brand/index.ts';
  import { saveBlob } from '#lib/download.ts';
  import { tick } from 'svelte';
  import { t } from '#lib/i18n/en.ts';
  import { createRecoveryKit, KIT_FILENAME, vaultErrorText, type VaultStatus } from './api.ts';
  import { withSecrets } from './stepup.svelte.ts';

  const p: { status: VaultStatus; onchange?: () => void } = $props();

  const INIT_COMMAND = 'sudo aio-ops vault init';
  // Literal `icon:` values keep these in the font subset (they reach `Note` as a prop).
  const icons = { sealed: { icon: 'lock' }, notSetUp: { icon: 'key_off' }, kit: { icon: 'key' } } as const;

  let busy = $state(false);
  let kitSaved = $state(false);
  let error = $state<string | null>(null);
  let doneEl = $state<HTMLElement>();

  const sealedCopy = $derived.by(() => {
    switch (p.status.sealed_reason) {
      case 'no_unlock_key':
        return t('vault.banner.sealed.noKey');
      case 'keyring_damaged':
        return t('vault.banner.sealed.damaged');
      case 'wrong_unlock_key':
        return t('vault.banner.sealed.wrong');
      default:
        return t('vault.banner.sealed.generic');
    }
  });

  /** Makes the kit, hands it to the browser as a file and drops it. It is never kept or shown. */
  async function downloadKit() {
    busy = true;
    error = null;
    try {
      // The kit needs sudo as well as the passkey: ask for both at once.
      const kit = await withSecrets(createRecoveryKit, { sudo: true });
      saveBlob(new Blob([kit.kit], { type: 'text/plain' }), KIT_FILENAME);
      kitSaved = true;
      p.onchange?.();
      // The button is about to unmount: keep focus on the confirmation.
      await tick();
      doneEl?.focus();
    } catch (e) {
      error = vaultErrorText(e);
    } finally {
      busy = false;
    }
  }
</script>

{#if kitSaved}
  <!-- Outside the state switch: the status reloads to `unlocked` and the confirmation must stay. -->
  <div class="done" tabindex="-1" bind:this={doneEl}>
    <Note kind="ok">{t('vault.banner.kit.done')}</Note>
  </div>
{/if}

{#if p.status.state === 'not_set_up'}
  <Note kind="warn" icon={icons.notSetUp.icon}>
    <p>{t('vault.banner.notSetUp')}</p>
    <p class="hint">{t('vault.banner.notSetUp.hint')}</p>
    <CopyLine value={INIT_COMMAND} mono copiedMsg={t('vault.banner.notSetUp.copied')} />
  </Note>
{:else if p.status.state === 'needs_recovery_kit'}
  {#if !kitSaved}
    <Note kind="warn" icon={icons.kit.icon}>
      <p><b>{t('vault.banner.kit.title')}</b></p>
      <p>{t('vault.banner.kit.body')}</p>
      <div class="act">
        <Button icon="download" {busy} onclick={downloadKit}>{t('vault.banner.kit.button')}</Button>
      </div>
    </Note>
    {#if error}<Note kind="bad">{error}</Note>{/if}
  {/if}
{:else if p.status.state === 'sealed'}
  {#if p.status.sealed_reason === 'starting'}
    <Note kind="info">{t('vault.banner.starting')}</Note>
  {:else}
    <Note kind="bad" icon={icons.sealed.icon}>{sealedCopy}</Note>
  {/if}
{/if}

<style>
  p {
    margin: 0 0 var(--b-s2);
  }
  .hint {
    color: var(--on-surface-variant);
  }
  .act {
    margin-top: var(--b-s3);
  }
  .done:focus {
    outline: none;
  }
</style>
