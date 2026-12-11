<script lang="ts">
  import { Progress, copyId } from '#lib/brand/index.ts';
  import Icon from '#lib/components/Icon.svelte';
  import { t } from '#lib/i18n/en.ts';
  import type { DiskView } from '../api.ts';
  import { bytesOf, duration, pct } from '../format.ts';

  const p: { disks: DiskView[] | null; failed: boolean } = $props();
  const uid = $props.id();

  /** A mount is flagged at over 90 % used, or when it is forecast to fill within 30 days. */
  const NEAR_PCT = 90;
  const NEAR_S = 30 * 86_400;
  /** Mounts longer than this get a copy button. */
  const LONG_MOUNT = 24;

  const near = (d: DiskView) => d.used_pct > NEAR_PCT || (d.full_in_s != null && d.full_in_s < NEAR_S);
</script>

<section class="card" aria-labelledby="{uid}-title">
  <div class="card-head"><h2 id="{uid}-title">{t('observe.disk.title')}</h2></div>
  {#if p.disks === null}
    <p class="muted note">{p.failed ? t('observe.metrics.unavailable') : ''}</p>
  {:else if p.disks.length === 0}
    <p class="muted note">{t('observe.disk.empty')}</p>
  {:else}
    <table>
      <thead>
        <tr>
          <th scope="col">{t('observe.disk.mount')}</th>
          <th scope="col">{t('observe.disk.used')}</th>
          <th scope="col">{t('observe.disk.inodes')}</th>
          <th scope="col">{t('observe.disk.fullIn')}</th>
        </tr>
      </thead>
      <tbody>
        {#each p.disks as d (d.mount)}
          <tr>
            <td>
              {#if d.mount.length > LONG_MOUNT}
                <span class="mono mount" use:copyId={d.mount}>{d.mount}</span>
              {:else}
                <span class="mono mount">{d.mount}</span>
              {/if}
            </td>
            <td class="used">
              <Progress value={d.used} max={d.total} label={bytesOf(d.used, d.total)} />
              {#if near(d)}
                <span class="warn-pill"><Icon name="warning" />{t('observe.disk.nearFull')}</span>
              {/if}
            </td>
            <td>{d.inodes_pct == null ? '—' : pct(d.inodes_pct)}</td>
            <td>{d.full_in_s == null ? t('observe.disk.never') : duration(d.full_in_s)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</section>

<style>
  .note {
    margin: 0;
  }
  table {
    width: 100%;
    border-collapse: collapse;
  }
  th {
    text-align: start;
    font-size: var(--b-t-xs);
    font-weight: 500;
    color: var(--b-ink-2);
  }
  th,
  td {
    padding: var(--b-s2) var(--b-s3);
    border-bottom: 1px solid var(--b-line);
    vertical-align: middle;
  }
  .mount {
    overflow-wrap: anywhere;
  }
  .used {
    min-width: 220px;
  }
  /* The brand Progress label is ink-3, under 4.5:1 on the card; the usage figures are body text. */
  .used :global(.b-prog) {
    color: var(--b-ink-2);
  }
  .warn-pill {
    display: inline-flex;
    align-items: center;
    gap: var(--b-s1);
    margin-top: var(--b-s1);
    font-size: var(--b-t-xs);
    font-weight: 500;
    color: var(--b-warn);
  }
  .warn-pill :global(.ms) {
    font-size: 16px;
  }
</style>
