<script lang="ts">
  import { Button, CopyLine, Note } from '#lib/brand/index.ts';
  import { saveBlob } from '#lib/download.ts';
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

  const sealedCopy = $derived.by(() => {
    switch (p.status.sealed_reason) {
      case 'no_unlock_key':
        return t('vault.banner.sealed.noKey');
      case 'keyring_damaged':
        return t('vault.banner.sealed.damaged');
      case 'wrong_unlock_key':
        return t('vault.banner.sealed.wrong');
      default:
        return t('vault.banner.sealed.damaged');
    }
  });

  /** Makes the kit, hands it to the browser as a file and drops it. It is never kept or shown. */
  async function downloadKit() {
    busy = true;
    error = null;
    try {
      // The kit needs sudo as well as the passkey: ask for both at once.
      let kit = await withSecrets(createRecoveryKit, { sudo: true });
      saveBlob(new Blob([kit.kit], { type: 'text/plain' }), KIT_FILENAME);
      kit = { kit: '', created_at: kit.created_at };
      kitSaved = true;
      p.onchange?.();
    } catch (e) {
      error = vaultErrorText(e);
    } finally {
      busy = false;
    }
  }
</script>

{#if p.status.state === 'not_set_up'}
  <Note kind="warn" icon={icons.notSetUp.icon}>
    <p>{t('vault.banner.notSetUp')}</p>
    <p class="hint">{t('vault.banner.notSetUp.hint')}</p>
    <CopyLine value={INIT_COMMAND} mono copiedMsg={t('vault.banner.notSetUp.copied')} />
  </Note>
{:else if p.status.state === 'needs_recovery_kit'}
  {#if kitSaved}
    <Note kind="ok">{t('vault.banner.kit.done')}</Note>
  {:else}
    <Note kind="warn" icon={icons.kit.icon}>
      <p><b>{t('vault.banner.kit.title')}</b></p>
      <p>{t('vault.banner.kit.body')}</p>
      {#if error}<p class="err" role="alert">{error}</p>{/if}
      <div class="act">
        <Button icon="download" {busy} onclick={downloadKit}>{t('vault.banner.kit.button')}</Button>
      </div>
    </Note>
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
    color: var(--b-ink-3, inherit);
  }
  .err {
    color: var(--b-err);
  }
  .act {
    margin-top: var(--b-s3);
    max-width: 320px;
  }
</style>
