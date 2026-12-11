<script lang="ts">
  import { Button, toast } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import { onDestroy } from 'svelte';
  import { revealValue, vaultErrorText } from './api.ts';
  import { withSecrets } from './stepup.svelte.ts';

  /** `layer` names the layer to reveal: `shared` or an environment slug. */
  const p: { project: string; keyName: string; layer: string } = $props();

  // Literal `icon:` values keep these in the icon subset.
  const icons = {
    reveal: { icon: 'visibility' },
    hide: { icon: 'visibility_off' },
    copy: { icon: 'content_copy' }
  } as const;
  const SECONDS = 30;
  let value = $state('');
  let left = $state(0);
  let live = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);
  let timer: ReturnType<typeof setInterval> | undefined;
  let deadline = 0;

  const layerName = $derived(p.layer === 'shared' ? t('vault.layer.sharedName') : p.layer);

  function hide() {
    clearInterval(timer);
    timer = undefined;
    value = '';
    left = 0;
    live = t('vault.reveal.hidden');
  }

  // The value never outlives this component.
  onDestroy(() => {
    clearInterval(timer);
    value = '';
  });

  async function reveal() {
    busy = true;
    error = null;
    try {
      // Reveal needs only the secrets window (the passkey), not sudo.
      const text = await withSecrets(() => revealValue(p.project, p.keyName, p.layer));
      clearInterval(timer);
      value = text;
      deadline = Date.now() + SECONDS * 1000;
      left = SECONDS;
      live = t('vault.reveal.shown', { n: SECONDS });
      timer = setInterval(() => {
        // From the deadline, so a throttled timer cannot keep the value past 30 s.
        left = Math.ceil((deadline - Date.now()) / 1000);
        if (left <= 0) hide();
        else if (left <= 5 || left % 10 === 0) live = t('vault.reveal.hides', { n: left });
      }, 1000);
    } catch (e) {
      error = vaultErrorText(e);
    } finally {
      busy = false;
    }
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      toast(t('vault.reveal.copied'));
    } catch {
      toast(t('access.brand.copyFailed'));
    }
  }
</script>

{#if value}
  <div class="shown">
    <span class="sr-only">{t('vault.reveal.value', { key: p.keyName })}</span>
    <code class="val mono">{value}</code>
    <span class="muted layer">{t('vault.reveal.layer', { layer: layerName })}</span>
    <span class="muted timer" aria-hidden="true">{t('vault.reveal.hides', { n: left })}</span>
    <div class="row">
      <Button variant="link" icon={icons.copy.icon} onclick={copy}>{t('vault.reveal.copy')}</Button>
      <Button variant="link" icon={icons.hide.icon} onclick={hide}>{t('vault.reveal.hide')}</Button>
    </div>
  </div>
{:else}
  <Button
    variant="link"
    icon={icons.reveal.icon}
    {busy}
    onclick={reveal}
    ><span class="sr-only">{t('vault.reveal.buttonFor', { key: p.keyName, layer: layerName })}</span><span aria-hidden="true"
      >{t('vault.reveal.button')}</span
    ></Button>
{/if}
{#if error}<div class="err" role="alert">{error}</div>{/if}
<span class="sr-only" aria-live="polite">{live}</span>

<style>
  .shown {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--b-s1);
  }
  .val {
    display: inline-block;
    max-width: 100%;
    padding: var(--b-s1) var(--b-s2);
    border-radius: var(--b-s2);
    background: var(--b-card-2);
    color: var(--b-ink);
    overflow-wrap: anywhere;
  }
  .layer,
  .timer {
    font-size: var(--b-t-xs);
  }
  .row {
    display: flex;
    gap: var(--b-s2);
  }
  .err {
    font-size: var(--b-t-sm);
    color: var(--b-err);
  }
</style>
