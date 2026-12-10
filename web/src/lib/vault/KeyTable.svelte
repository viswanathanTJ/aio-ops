<script lang="ts">
  import { Button, Chip, Note, copyId } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import { SHARED, type VaultKeyLayer, type VaultKeyView } from './api.ts';
  import RevealValue from './RevealValue.svelte';
  import { shortDate } from './util.ts';

  const p: {
    keys: VaultKeyView[];
    /** The project's environment slugs, in display order. */
    envs: string[];
    project: string;
    role: string;
    /** True when the Vault is ready for writes. */
    canWrite: boolean;
    query: string;
    onhistory: (key: VaultKeyView) => void;
    onreplace: (key: VaultKeyView) => void;
  } = $props();

  // Literal `icon:` values keep these in the icon subset (they reach `Note` as a prop).
  const icons = {
    viewer: { icon: 'visibility' },
    history: { icon: 'history' },
    edit: { icon: 'edit' }
  } as const;

  let filter = $state<'all' | 'attention'>('all');

  const layers = $derived([SHARED, ...p.envs]);
  const isViewer = $derived(p.role === 'viewer');
  const mayWrite = $derived(p.canWrite && (p.role === 'owner' || p.role === 'operator'));

  const layerOf = (k: VaultKeyView, layer: string): VaultKeyLayer | undefined =>
    k.layers.find((l) => (l.env ?? SHARED) === layer);
  const needsAttention = (k: VaultKeyView) => k.layers.some((l) => !l.tombstone && (l.is_empty || l.is_placeholder));
  /** Owners reveal any layer; Operators never the shared one (the server checks the policy too). */
  const mayReveal = (k: VaultKeyView, layer: string, l: VaultKeyLayer) =>
    k.kind === 'secret' &&
    k.revealable &&
    !l.tombstone &&
    !l.is_empty &&
    (p.role === 'owner' || (p.role === 'operator' && layer !== SHARED));

  const matching = $derived(
    p.keys.filter((k) => !p.query.trim() || k.name.toLowerCase().includes(p.query.trim().toLowerCase()))
  );
  const shown = $derived(filter === 'attention' ? matching.filter(needsAttention) : matching);
  const attentionCount = $derived(matching.filter(needsAttention).length);
  const layerLabel = (layer: string) => (layer === SHARED ? t('vault.col.shared') : layer);
</script>

{#if isViewer}
  <Note kind="info" icon={icons.viewer.icon}>{t('vault.viewer.note')}</Note>
{/if}

<div class="filters" role="group" aria-label={t('vault.filter.label')}>
  <button type="button" class="chipbtn" aria-pressed={filter === 'all'} onclick={() => (filter = 'all')}>
    {t('vault.filter.all')} · {matching.length}
  </button>
  <button type="button" class="chipbtn" aria-pressed={filter === 'attention'} onclick={() => (filter = 'attention')}>
    {t('vault.filter.attention')} · {attentionCount}
  </button>
</div>

{#if shown.length === 0}
  <p class="muted empty">{p.keys.length === 0 ? t('vault.empty.noKeysYet') : t('vault.empty.noKeys')}</p>
{:else}
  <div class="table-wrap">
    <table aria-label={t('vault.table.label')}>
      <thead>
        <tr>
          <th scope="col">{t('vault.col.key')}</th>
          {#each layers as layer (layer)}
            <th scope="col">{layerLabel(layer)}</th>
          {/each}
          <th scope="col"><span class="sr-only">{t('vault.col.actions')}</span></th>
        </tr>
      </thead>
      <tbody>
        {#each shown as k (k.name)}
          <tr>
            <td>
              <!-- A column of its own: the cell turns into a wrapping flex row on phones. -->
              <div class="keycell">
                <div class="name mono" use:copyId={k.name}>{k.name}</div>
                <div class="chips">
                  <Chip>{k.kind === 'secret' ? t('vault.chip.secret') : t('vault.chip.plain')}</Chip>
                  {#if k.revealable}<Chip>{t('vault.chip.revealable')}</Chip>{/if}
                  <Chip>{k.exposure === 'public' ? t('vault.chip.public') : t('vault.chip.serverOnly')}</Chip>
                </div>
              </div>
            </td>
            {#each layers as layer (layer)}
              {@const l = layerOf(k, layer)}
              <td>
                {#if !l}
                  <span class="muted">{t('vault.layer.notSet')}</span>
                {:else}
                  <div class="state">
                    {t(l.tombstone ? 'vault.layer.removed' : 'vault.layer.set', {
                      n: l.version,
                      date: shortDate(l.updated_at),
                      by: l.updated_by
                    })}
                  </div>
                  {#if l.is_empty || l.is_placeholder}
                    <div class="chips">
                      {#if l.is_empty}<Chip>{t('vault.chip.empty')}</Chip>{/if}
                      {#if l.is_placeholder}<Chip>{t('vault.chip.placeholder')}</Chip>{/if}
                    </div>
                  {/if}
                  {#if layer === SHARED && k.kind === 'plain' && k.value != null && !isViewer}
                    <code class="val mono">{k.value}</code>
                  {/if}
                  {#if mayReveal(k, layer, l)}
                    <RevealValue project={p.project} keyName={k.name} {layer} />
                  {/if}
                {/if}
              </td>
            {/each}
            <td class="acts">
              <Button variant="link" icon={icons.history.icon} onclick={() => p.onhistory(k)}
                ><span class="sr-only">{t('vault.row.historyFor', { key: k.name })}</span><span aria-hidden="true"
                  >{t('vault.row.history')}</span
                ></Button>
              {#if mayWrite}
                <Button variant="link" icon={icons.edit.icon} onclick={() => p.onreplace(k)}
                  ><span class="sr-only">{t('vault.row.replaceFor', { key: k.name })}</span><span aria-hidden="true"
                    >{t('vault.row.replace')}</span
                  ></Button>
              {/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<style>
  .filters {
    display: flex;
    gap: var(--b-s2);
    flex-wrap: wrap;
  }
  .chipbtn {
    min-height: 44px;
    padding: 0 var(--b-s4);
    border-radius: var(--b-r-pill);
    border: 1px solid var(--b-line);
    background: transparent;
    color: var(--b-ink-2);
    font: 500 var(--b-t-sm) var(--b-font);
    cursor: pointer;
  }
  .chipbtn[aria-pressed='true'] {
    background: var(--b-accent-soft);
    border-color: var(--b-accent);
    color: var(--b-ink);
  }
  .chipbtn:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
  .empty {
    margin: 0;
    padding: var(--b-s5) 0;
    text-align: center;
  }
  .table-wrap {
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--b-t-sm);
  }
  th {
    text-align: left;
    font-weight: 500;
    color: var(--on-surface-variant);
    padding: var(--b-s2) var(--b-s3);
  }
  td {
    vertical-align: top;
    padding: var(--b-s3);
    border-top: 1px solid var(--b-line);
  }
  .keycell {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    min-width: 0;
    max-width: 100%;
  }
  .name {
    font-weight: 600;
    overflow-wrap: anywhere;
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: var(--b-s1);
    margin-top: var(--b-s1);
  }
  .state {
    color: var(--b-ink-2);
  }
  .val {
    display: inline-block;
    margin-top: var(--b-s1);
    max-width: 100%;
    overflow-wrap: anywhere;
  }
  .acts {
    white-space: nowrap;
  }
</style>
