<script lang="ts">
  import { api, apiDownload, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { AUDIT_CATEGORIES } from '#lib/audit/categories.ts';
  import Banner from '#lib/components/Banner.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import { saveBlob } from '#lib/download.ts';
  import { formatDateTime } from '#lib/format.ts';
  import { en, t, type MessageKey } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';

  type AuditRow = components['schemas']['AuditRow'];
  type AuditPage = components['schemas']['AuditPage'];
  type VerifyView = components['schemas']['VerifyView'];

  const RANGES = [
    { value: '24h', key: 'audit.range.24h', hours: 24 },
    { value: '7d', key: 'audit.range.7d', hours: 24 * 7 },
    { value: '30d', key: 'audit.range.30d', hours: 24 * 30 },
    { value: 'all', key: 'audit.range.all', hours: 0 }
  ] as const satisfies readonly { value: string; key: MessageKey; hours: number }[];

  let rows = $state<AuditRow[]>([]);
  let nextCursor = $state<number | null>(null);
  let loaded = $state(false);
  let loadingMore = $state(false);
  let loadFailed = $state(false);
  let error = $state<string | null>(null);
  let verify = $state<VerifyView | null>(null);
  let verifying = $state(false);
  let verifyFailed = $state(false);
  let exporting = $state(false);
  let expanded = $state<number[]>([]);

  let chosen = $state<string[]>([]);
  let actor = $state('');
  let range = $state<string>('all');
  let generation = 0;

  /** The current filters as a query string (without `?`); `extra` goes first. Prefixes are `[a-z_]`, so commas stay literal. */
  function filterQuery(extra: string[] = []): string {
    const parts = [...extra];
    const prefixes = AUDIT_CATEGORIES.filter((c) => chosen.includes(c.key)).flatMap((c) => c.prefixes);
    if (prefixes.length) parts.push(`action=${prefixes.join(',')}`);
    if (actor.trim()) parts.push(`actor=${encodeURIComponent(actor.trim())}`);
    const hours = RANGES.find((r) => r.value === range)?.hours ?? 0;
    if (hours) parts.push(`from=${encodeURIComponent(new Date(Date.now() - hours * 3_600_000).toISOString())}`);
    return parts.join('&');
  }

  async function fetchPage(cursor: number | null): Promise<AuditPage> {
    const query = filterQuery(cursor === null ? [] : [`cursor=${cursor}`]);
    return api<AuditPage>('GET', `/api/audit${query ? `?${query}` : ''}`);
  }

  /** Replaces the list with the first page of the current filters. */
  async function reload() {
    const mine = ++generation;
    loadFailed = false;
    try {
      const page = await fetchPage(null);
      if (mine !== generation) return;
      rows = page.entries;
      nextCursor = page.next_cursor ?? null;
      expanded = [];
      loaded = true;
    } catch {
      if (mine === generation) loadFailed = true;
    }
  }

  async function loadMore() {
    if (nextCursor === null || loadingMore) return;
    const mine = generation;
    loadingMore = true;
    error = null;
    try {
      const page = await fetchPage(nextCursor);
      if (mine !== generation) return;
      rows = [...rows, ...page.entries];
      nextCursor = page.next_cursor ?? null;
    } catch (e) {
      error = e instanceof ApiFailure ? errorText(e) : t('error.network');
    } finally {
      loadingMore = false;
    }
  }

  async function runVerify() {
    verifying = true;
    verifyFailed = false;
    try {
      verify = await api<VerifyView>('GET', '/api/audit/verify');
    } catch {
      verifyFailed = true;
    } finally {
      verifying = false;
    }
  }

  onMount(() => {
    void reload();
    void runVerify();
  });

  function toggleCategory(key: string) {
    chosen = chosen.includes(key) ? chosen.filter((k) => k !== key) : [...chosen, key];
    void reload();
  }

  async function exportAs(format: 'csv' | 'json') {
    exporting = true;
    error = null;
    try {
      const { blob, filename } = await apiDownload(`/api/audit/export?${filterQuery([`format=${format}`])}`);
      saveBlob(blob, filename);
    } catch (e) {
      error = e instanceof ApiFailure && e.code !== 'sudo_required' ? errorText(e) : t('audit.export.failed');
    } finally {
      exporting = false;
    }
  }

  function toggleRow(seq: number) {
    expanded = expanded.includes(seq) ? expanded.filter((s) => s !== seq) : [...expanded, seq];
  }

  const actionLabel = (action: string) => {
    const key = `audit.action.${action}`;
    return key in en ? en[key as MessageKey] : action;
  };
  const resultKey = (result: string): MessageKey =>
    result === 'ok' ? 'audit.result.ok' : result === 'denied' ? 'audit.result.denied' : 'audit.result.error';
  const SHORT_AGENT = 32;
  const shortAgent = (ua: string) => (ua.length > SHORT_AGENT ? `${ua.slice(0, SHORT_AGENT - 1)}…` : ua);
</script>

<section aria-labelledby="audit-title">
  <h2 id="audit-title" class="sr-only">{t('audit.title')}</h2>

  {#if verifyFailed}
    <div class="banner bad" role="alert">
      <Icon name="gpp_bad" fill />
      <p>{t('audit.verify.failed')}</p>
      <button type="button" class="btn text" disabled={verifying} onclick={() => void runVerify()}>
        {verifying ? t('audit.verify.running') : t('audit.verify.run')}
      </button>
    </div>
  {:else if verify && !verify.ok}
    <div class="banner bad" role="alert">
      <Icon name="gpp_bad" fill />
      <p>{t('audit.verify.broken', { seq: verify.first_bad_seq ?? 0 })}</p>
      <button type="button" class="btn text" disabled={verifying} onclick={() => void runVerify()}>
        {verifying ? t('audit.verify.running') : t('audit.verify.run')}
      </button>
    </div>
  {:else}
    <div class="banner good" role="status">
      <Icon name="verified" fill />
      <p>
        {#if verify}{t('audit.verify.ok', { n: verify.checked, days: verify.retention_days })}{:else}{t('audit.verify.running')}{/if}
      </p>
      <button type="button" class="btn text" disabled={verifying} onclick={() => void runVerify()}>
        {verifying ? t('audit.verify.running') : t('audit.verify.run')}
      </button>
    </div>
  {/if}

  {#if error}<Banner kind="error" message={error} />{/if}

  <div class="card">
    <div class="filters" role="group" aria-label={t('audit.filters')}>
      <div class="chips" role="group" aria-label={t('audit.cats')}>
        {#each AUDIT_CATEGORIES as cat (cat.key)}
          <button
            type="button"
            class="chip"
            class:on={chosen.includes(cat.key)}
            aria-pressed={chosen.includes(cat.key)}
            onclick={() => toggleCategory(cat.key)}
          >
            <Icon name={cat.icon} />{t(cat.key)}
          </button>
        {/each}
      </div>
      <label class="field">
        <span>{t('audit.actor')}</span>
        <input type="text" bind:value={actor} onchange={() => void reload()} spellcheck="false" autocapitalize="off" autocomplete="off" />
      </label>
      <label class="field">
        <span>{t('audit.range')}</span>
        <select bind:value={range} onchange={() => void reload()}>
          {#each RANGES as r (r.value)}<option value={r.value}>{t(r.key)}</option>{/each}
        </select>
      </label>
      <span class="spacer"></span>
      <button type="button" class="btn outlined" disabled={exporting} onclick={() => void exportAs('csv')}>
        <Icon name="download" />{t('audit.export.csv')}
      </button>
      <button type="button" class="btn outlined" disabled={exporting} onclick={() => void exportAs('json')}>
        <Icon name="download" />{t('audit.export.json')}
      </button>
    </div>

    {#if loadFailed}
      <Banner kind="error" message={t('audit.error.load')} />
    {:else if !loaded}
      <p class="muted">{t('audit.loading')}</p>
    {:else if rows.length === 0}
      <p class="muted">{t('audit.empty')}</p>
    {:else}
      <div class="table-wrap">
        <table aria-label={t('audit.list')}>
          <thead>
            <tr>
              <th scope="col"><span class="sr-only">{t('audit.row.summary')}</span></th>
              <th scope="col">{t('audit.col.time')}</th>
              <th scope="col">{t('audit.col.actor')}</th>
              <th scope="col">{t('audit.col.action')}</th>
              <th scope="col">{t('audit.col.target')}</th>
              <th scope="col">{t('audit.col.source')}</th>
              <th scope="col">{t('audit.col.result')}</th>
            </tr>
          </thead>
          <tbody>
            {#each rows as row (row.seq)}
              {@const open = expanded.includes(row.seq)}
              <tr>
                <td class="toggle">
                  <button
                    type="button"
                    class="icon-btn"
                    aria-expanded={open}
                    aria-controls="audit-detail-{row.seq}"
                    aria-label={t(open ? 'audit.row.hide' : 'audit.row.show', { action: actionLabel(row.action), seq: row.seq })}
                    onclick={() => toggleRow(row.seq)}
                  >
                    {#if open}<Icon name="expand_less" />{:else}<Icon name="expand_more" />{/if}
                  </button>
                </td>
                <td class="nowrap">{formatDateTime(row.ts)}</td>
                <td>{row.actor_name ?? row.actor_kind}</td>
                <td>
                  <span>{actionLabel(row.action)}</span>
                  <code class="raw">{row.action}</code>
                </td>
                <td>{row.target_name ?? row.target ?? ''}</td>
                <td>
                  {#if row.ip}<span>{row.ip}</span>{/if}
                  {#if row.user_agent}<span class="muted" title={row.user_agent}>{row.ip ? ' · ' : ''}{shortAgent(row.user_agent)}</span>{/if}
                </td>
                <td>
                  <span class="tag"><span class="dot" class:warn={row.result === 'denied'} class:err={row.result === 'error'}></span>{t(resultKey(row.result))}</span>
                </td>
              </tr>
              {#if open}
                <tr id="audit-detail-{row.seq}" class="detail">
                  <td></td>
                  <td colspan="6">
                    <dl class="facts">
                      <dt>{t('audit.row.summary')}</dt>
                      <dd><pre>{JSON.stringify(row.summary, null, 2)}</pre></dd>
                      <dt>{t('audit.row.hash')}</dt>
                      <dd><code class="hash">{row.hash}</code></dd>
                    </dl>
                  </td>
                </tr>
              {/if}
            {/each}
          </tbody>
        </table>
      </div>
      {#if nextCursor !== null}
        <div class="more">
          <button type="button" class="btn tonal" disabled={loadingMore} onclick={() => void loadMore()}>{t('audit.more')}</button>
        </div>
      {/if}
    {/if}
  </div>
</section>

<style>
  .banner {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 16px;
    border-radius: var(--r-m);
    margin-bottom: 16px;
  }
  .banner p {
    margin: 0;
    flex: 1;
  }
  .banner.good {
    background: var(--surface-c-low);
    color: var(--on-surface);
  }
  .banner.bad {
    background: var(--error-container);
    color: var(--on-error-container);
  }
  .banner.bad .btn.text {
    color: var(--on-error-container);
  }
  .filters {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: 12px 16px;
    margin-bottom: 16px;
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    width: 100%;
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 32px;
    padding: 0 12px;
    border-radius: 8px;
    border: 1px solid var(--outline);
    background: none;
    color: var(--on-surface-variant);
    font: 500 14px/1 var(--font);
    cursor: pointer;
  }
  .chip :global(.ms) {
    font-size: 18px;
  }
  .chip.on {
    background: var(--secondary-container);
    color: var(--on-secondary-container);
    border-color: transparent;
  }
  .field {
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: var(--fs-label);
    color: var(--on-surface-variant);
  }
  .field input,
  .field select {
    height: 40px;
    padding: 0 12px;
    border-radius: var(--r-s);
    border: 1px solid var(--outline);
    background: transparent;
    color: var(--on-surface);
    font: inherit;
    font-size: 14px;
  }
  .spacer {
    flex: 1;
  }
  .table-wrap {
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
  }
  th {
    padding: 8px 12px;
    text-align: left;
    font-size: var(--fs-label);
    font-weight: 500;
    color: var(--on-surface-variant);
    border-bottom: 1px solid var(--outline-variant);
    white-space: nowrap;
  }
  td {
    padding: 8px 12px;
    border-bottom: 1px solid var(--outline-variant);
    vertical-align: top;
  }
  td.toggle {
    padding: 0 0 0 4px;
    width: 40px;
  }
  .nowrap {
    white-space: nowrap;
  }
  .raw {
    display: block;
    font-size: var(--fs-label);
    color: var(--on-surface-variant);
  }
  .detail td {
    background: var(--surface-c);
  }
  pre {
    margin: 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    font-size: 13px;
  }
  .hash {
    overflow-wrap: anywhere;
    font-size: 13px;
  }
  .more {
    display: flex;
    justify-content: center;
    margin-top: 16px;
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
