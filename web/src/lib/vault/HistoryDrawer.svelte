<script lang="ts">
  import { Button, Chip, Field } from '#lib/brand/index.ts';
  import { t, en, type MessageKey } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';
  import {
    listVersions,
    restoreVersion,
    SHARED,
    vaultErrorText,
    type VaultValueVersion
  } from './api.ts';
  import { withSecrets } from './stepup.svelte.ts';
  import { shortDate } from './util.ts';

  const p: {
    project: string;
    keyName: string;
    /** Layers to pick from: `shared` and the project's environments. */
    layers: string[];
    /** The layer shown first. */
    initialLayer: string;
    canRestore: (layer: string) => boolean;
    onclose: () => void;
    onrestored: (message: string) => void;
  } = $props();

  let dialog: HTMLDialogElement;
  /* svelte-ignore state_referenced_locally */
  let layer = $state(p.initialLayer);
  let versions = $state<VaultValueVersion[] | null>(null);
  let error = $state<string | null>(null);
  let busy = $state<number | null>(null);

  const id = $props.id();
  const titleId = `${id}-title`;

  onMount(() => dialog.showModal());

  let seq = 0;
  async function load() {
    const mine = ++seq;
    const asked = layer;
    versions = null;
    error = null;
    try {
      const list = await listVersions(p.project, p.keyName, asked);
      if (mine === seq) versions = list;
    } catch (e) {
      if (mine !== seq) return;
      versions = [];
      error = vaultErrorText(e);
    }
  }

  // Reload whenever the layer changes (and once at the start).
  $effect(() => {
    void layer;
    void load();
  });

  const source = (s: string) => {
    const key = `vault.history.source.${s}` as MessageKey;
    return key in en ? t(key) : s;
  };

  async function restore(n: number) {
    busy = n;
    error = null;
    try {
      await withSecrets(() => restoreVersion(p.project, p.keyName, n, layer));
      p.onrestored(t('vault.history.restored', { n }));
      await load();
    } catch (e) {
      error = vaultErrorText(e);
    } finally {
      busy = null;
    }
  }

  const layerLabel = (l: string) => (l === SHARED ? t('vault.col.shared') : l);
</script>

<dialog class="modal" bind:this={dialog} aria-labelledby={titleId} onclose={p.onclose}>
  <h2 id={titleId}>{t('vault.history.title', { key: p.keyName })}</h2>
  <p class="muted body">{t('vault.history.body')}</p>

  {#if p.layers.length > 1}
    <Field id="{id}-layer" label={t('vault.history.layer')}>
      <select id="{id}-layer" bind:value={layer}>
        {#each p.layers as l (l)}
          <option value={l}>{layerLabel(l)}</option>
        {/each}
      </select>
    </Field>
  {/if}

  {#if error}<p class="err" role="alert">{error}</p>{/if}

  {#if versions === null}
    <p class="muted" role="status">{t('vault.history.loading')}</p>
  {:else}
    <ul>
      {#each versions as v, i (v.version)}
        <li>
          <div class="info">
            <div>
              <b>v{v.version}</b>
              · {shortDate(v.created_at)} · {v.created_by} · {source(v.source)}
              {#if v.restored_from_version !== null && v.restored_from_version !== undefined}
                · {t('vault.history.restoredFrom', { n: v.restored_from_version })}
              {/if}
            </div>
            <div class="chips">
              {#if i === 0}<Chip>{t('vault.history.current')}</Chip>{/if}
              {#if v.tombstone}<Chip>{t('vault.chip.removed')}</Chip>{/if}
              {#if v.is_empty && !v.tombstone}<Chip>{t('vault.chip.empty')}</Chip>{/if}
              {#if v.is_placeholder}<Chip>{t('vault.chip.placeholder')}</Chip>{/if}
            </div>
          </div>
          {#if p.canRestore(layer) && !v.tombstone && i > 0}
            <div class="act">
              <Button variant="ghost" busy={busy === v.version} onclick={() => restore(v.version)}
                ><span class="sr-only">{t('vault.history.restoreFor', { n: v.version })}</span><span aria-hidden="true"
                  >{t('vault.history.restore')}</span
                ></Button>
            </div>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}

  <div class="actions">
    <Button variant="ghost" onclick={() => dialog.close()}>{t('vault.history.close')}</Button>
  </div>
</dialog>

<style>
  dialog.modal {
    width: min(540px, calc(100vw - 32px));
  }
  .body {
    font-size: var(--b-t-sm);
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--b-s2);
    max-height: 40vh;
    overflow-y: auto;
  }
  li {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--b-s3);
    padding: var(--b-s3);
    border-radius: var(--b-r-ctl);
    background: var(--b-card-2);
    font-size: var(--b-t-sm);
  }
  .chips {
    display: flex;
    gap: var(--b-s1);
    flex-wrap: wrap;
    margin-top: var(--b-s1);
  }
  .act {
    flex: 0 0 auto;
    min-width: 8em;
  }
  .err {
    margin: 0;
    color: var(--b-err);
    font-size: var(--b-t-sm);
  }
</style>
