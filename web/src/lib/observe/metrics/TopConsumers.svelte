<script lang="ts">
  import { t } from '#lib/i18n/en.ts';
  import type { TopItem } from '../api.ts';
  import Sparkline from '../charts/Sparkline.svelte';
  import { byUnit } from '../format.ts';

  type By = 'cpu' | 'mem' | 'net';
  const BYS: By[] = ['cpu', 'mem', 'net'];

  let { items, by = $bindable() }: { items: TopItem[]; by: By } = $props();
  const uid = $props.id();
</script>

<section class="card" aria-labelledby="{uid}-title">
  <div class="card-head">
    <h2 id="{uid}-title">{t('observe.top.title')}</h2>
    <span class="grow"></span>
    <div class="seg" role="radiogroup" aria-label={t('observe.top.byLabel')}>
      {#each BYS as b (b)}
        <button
          type="button"
          role="radio"
          class:sel={b === by}
          aria-checked={b === by}
          onclick={() => (by = b)}
        >
          {t(`observe.top.${b}`)}
        </button>
      {/each}
    </div>
  </div>
  <table>
    <thead>
      <tr>
        <th scope="col">{t('observe.top.name')}</th>
        <th scope="col">{t('observe.top.value')}</th>
        <th scope="col">{t('observe.top.trend')}</th>
      </tr>
    </thead>
    <tbody>
      {#each items as it (it.key)}
        <tr>
          <td class="name">{it.label}</td>
          <td>{byUnit(it.value, it.unit)}</td>
          <td class="trend"><Sparkline values={it.trend} label={t('observe.chart.spark', { label: it.label })} /></td>
        </tr>
      {/each}
    </tbody>
  </table>
</section>

<style>
  .card-head {
    flex-wrap: wrap;
  }
  .grow {
    flex: 1;
  }
  .seg {
    display: inline-flex;
    padding: 2px;
    border-radius: var(--b-r-pill);
    background: var(--b-card-2);
  }
  .seg button {
    min-width: 44px;
    min-height: 44px;
    padding: 0 var(--b-s3);
    border: 0;
    border-radius: var(--b-r-pill);
    background: transparent;
    color: var(--b-ink-2);
    font: 500 var(--b-t-sm) var(--b-font);
    cursor: pointer;
  }
  .seg button.sel {
    background: var(--b-accent-soft);
    color: var(--b-ink);
  }
  .seg button:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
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
  .name {
    overflow-wrap: anywhere;
  }
  .trend {
    min-width: 120px;
  }
</style>
