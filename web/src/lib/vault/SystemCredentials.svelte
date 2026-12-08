<script lang="ts">
  import { t, en, type MessageKey } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';
  import { listSystem, type SystemCredential } from './api.ts';
  import { shortDate } from './util.ts';

  /** True while some system credential is still held by the pre-Vault stub. */
  const p: { onStub: boolean } = $props();

  let rows = $state<SystemCredential[] | null>(null);
  let failed = $state(false);

  onMount(async () => {
    try {
      rows = await listSystem();
    } catch {
      failed = true;
    }
  });

  const owner = (kind: string) => {
    const key = `vault.system.owner.${kind}` as MessageKey;
    return key in en ? t(key) : kind;
  };
</script>

<section class="card" aria-labelledby="vault-system-title">
  <div class="head">
    <h3 id="vault-system-title">{t('vault.system.title')}</h3>
    <span class="tag">{t('vault.system.names')}</span>
  </div>
  <p class="muted body">{t('vault.system.body')}</p>
  {#if p.onStub}
    <p class="muted body">{t('vault.system.stub')}</p>
  {/if}

  {#if failed}
    <p class="err" role="alert">{t('vault.system.loadFailed')}</p>
  {:else if rows !== null}
    <div class="table-wrap">
      <table aria-label={t('vault.system.title')}>
        <thead>
          <tr>
            <th scope="col">{t('vault.system.col.credential')}</th>
            <th scope="col">{t('vault.system.col.owner')}</th>
            <th scope="col">{t('vault.system.col.updated')}</th>
          </tr>
        </thead>
        <tbody>
          {#each rows as r (`${r.owner_kind}/${r.owner_id}/${r.field}`)}
            <tr>
              <td class="mono">{r.field}</td>
              <td>{owner(r.owner_kind)}</td>
              <td class="muted">{shortDate(r.updated_at)}</td>
            </tr>
          {:else}
            <tr><td colspan="3" class="muted">{t('vault.system.empty')}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</section>

<style>
  .card {
    padding: var(--b-s4);
    border-radius: var(--b-r-card);
    background: var(--b-card);
    border: 1px solid var(--b-line);
  }
  .head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--b-s3);
  }
  h3 {
    margin: 0;
    font-size: var(--b-t-md);
    font-weight: 500;
  }
  .body {
    margin: var(--b-s2) 0;
    font-size: var(--b-t-sm);
  }
  .err {
    color: var(--b-err);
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
    padding: var(--b-s3);
    border-top: 1px solid var(--b-line);
  }
</style>
