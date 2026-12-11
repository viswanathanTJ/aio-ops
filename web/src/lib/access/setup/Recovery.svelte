<script lang="ts">
  import { Button, CodeGrid, Note, Pair } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import StepHead from '../StepHead.svelte';

  /**
   * `saved` means an earlier visit already acknowledged the codes and downloaded the kit: the codes
   * are gone from this browser, so only Finish is left. `replaced` means these codes replaced a set
   * an earlier visit generated. `passkeys` is how many passkeys the owner has.
   */
  const p: {
    codes: string[];
    saved: boolean;
    replaced: boolean;
    passkeys: number;
    acked: boolean;
    busy: boolean;
    canFinish: boolean;
    error: string | null;
    oncopy: () => void;
    ondownload: () => void;
    onack: (checked: boolean) => void;
    onfinish: () => void;
    onretry: () => void;
  } = $props();
</script>

<StepHead title={t('access.setup.recovery.title')} sub={t('access.setup.recovery.sub')} left />
{#if p.passkeys > 0}
  <Note kind="ok">
    {p.passkeys === 1
      ? t('access.setup.recovery.passkeyOne', { n: p.passkeys })
      : t('access.setup.recovery.passkeyMany', { n: p.passkeys })}
  </Note>
{/if}
{#if p.replaced && !p.saved && p.codes.length > 0}
  <Note kind="warn">{t('access.setup.recovery.replaced')}</Note>
{/if}
{#if p.saved}
  <Note kind="ok">{t('access.setup.recovery.kitDone')}</Note>
{:else}
  <CodeGrid codes={p.codes} />
  <div class="tools">
    <Pair>
      <Button variant="ghost" icon="content_copy" disabled={p.codes.length === 0} onclick={p.oncopy}>
        {t('access.setup.recovery.copy')}
      </Button>
      <Button variant="ghost" icon="download" disabled={p.codes.length === 0} onclick={p.ondownload}>
        {t('access.setup.recovery.kit')}
      </Button>
    </Pair>
  </div>
  <label class="check-row">
    <input
      type="checkbox"
      checked={p.acked}
      disabled={p.codes.length === 0}
      onchange={(e) => p.onack(e.currentTarget.checked)}
    />
    {t('access.setup.recovery.ack')}
  </label>
{/if}
{#if p.error}<Note kind="bad">{p.error}</Note>{/if}
{#if p.error && !p.saved && p.codes.length === 0}
  <Button variant="ghost" busy={p.busy} onclick={p.onretry}>{t('access.setup.recovery.retry')}</Button>
{/if}
<Button busy={p.busy} disabled={!p.canFinish} onclick={p.onfinish}>{t('access.setup.recovery.finish')}</Button>

<style>
  .check-row {
    display: flex;
    gap: var(--b-s3);
    align-items: center;
    cursor: pointer;
    font-size: var(--b-t-sm);
    color: var(--b-ink-2);
    min-height: 44px;
  }
  .check-row input {
    flex: none;
    width: 22px;
    height: 22px;
    margin: 0;
    accent-color: var(--b-accent);
  }
  /* Two buttons do not fit one 360 px phone row ("Download kit" would wrap): stack them. */
  @media (max-width: 480px) {
    .tools :global(.b-pair) {
      grid-template-columns: 1fr;
    }
  }
</style>
