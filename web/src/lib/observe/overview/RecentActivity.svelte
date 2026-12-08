<script lang="ts">
  import { resolve } from '$app/paths';
  import { api } from '#lib/api/client.ts';
  import type { components } from '#lib/api/schema.d.ts';
  import Icon from '#lib/components/Icon.svelte';
  import { en, t, type MessageKey } from '#lib/i18n/en.ts';
  import { onDestroy } from 'svelte';
  import { getEvents, type EventItem } from '../api.ts';
  import { ago } from '../format.ts';

  type AuditPage = components['schemas']['AuditPage'];
  type AuditRow = components['schemas']['AuditRow'];

  const LIMIT = 8;
  // `icon: '…'` literals so the font subset keeps every icon passed through `row.icon`.
  const ICONS = {
    info: { icon: 'info' },
    warning: { icon: 'warning' },
    critical: { icon: 'error' },
    audit: { icon: 'history' }
  } as const;

  type Row = { key: string; ts: number; icon: string; tone: string; text: string; source: string };

  const p: { now?: () => number; ready?: boolean } = $props();

  let rows = $state<Row[] | null>(null);
  let failed = $state(false);

  // Only the action label is shown for audit rows: names and targets could repeat text that frozen
  // e2e locators look for elsewhere on the page.
  const actionLabel = (action: string) => {
    const key = `audit.action.${action}`;
    return key in en ? en[key as MessageKey] : action;
  };

  // A known event kind gets its own label; any other shows the event's subject.
  const kindLabel = (e: EventItem) => {
    const key = `observe.kind.${e.kind}`;
    return key in en ? en[key as MessageKey] : e.subject;
  };

  function fromEvent(e: EventItem): Row {
    const sev = e.severity === 'critical' || e.severity === 'warning' ? e.severity : 'info';
    return {
      key: `e${e.id}`,
      ts: e.ts,
      icon: ICONS[sev].icon,
      tone: sev,
      text: kindLabel(e),
      source: t('observe.activity.event', { kind: e.kind })
    };
  }

  function fromAudit(a: AuditRow): Row {
    return {
      key: `a${a.seq}`,
      ts: new Date(a.ts).getTime() / 1000,
      icon: ICONS.audit.icon,
      tone: 'audit',
      text: actionLabel(a.action),
      source: t('observe.activity.audit', { action: a.action })
    };
  }

  /** Newest first; equal times keep a fixed order (audit before event, then by key). */
  function merge(events: EventItem[], audit: AuditRow[]): Row[] {
    return [...events.map(fromEvent), ...audit.map(fromAudit)]
      .filter((r) => Number.isFinite(r.ts))
      .sort((a, b) => b.ts - a.ts || a.key.localeCompare(b.key))
      .slice(0, LIMIT);
  }

  async function load(): Promise<void> {
    // Each source on its own: one failing does not hide the other.
    let events: EventItem[] | null = null;
    let audit: AuditRow[] | null = null;
    try {
      events = (await getEvents({ limit: LIMIT })).items;
    } catch {
      // Shown as missing below.
    }
    try {
      audit = (await api<AuditPage>('GET', `/api/audit?limit=${LIMIT}`)).entries;
    } catch {
      // Shown as missing below.
    }
    if (events === null && audit === null) {
      failed = true;
      return;
    }
    rows = merge(events ?? [], audit ?? []);
  }

  let box = $state<HTMLElement>();

  // The card sits below the fold on most screens, so it loads when it scrolls into view: a page
  // load then stays within the server's per-IP request budget, which every asset and API call of
  // the page shares. It starts watching once the page above has its data (`ready`), so the cards
  // above have their real height. Without IntersectionObserver (old browsers, jsdom) it loads at once.
  let started = false;
  let io: IntersectionObserver | undefined;
  onDestroy(() => io?.disconnect());
  $effect(() => {
    if (started || !box) return;
    if (typeof IntersectionObserver === 'undefined') {
      started = true;
      void load();
      return;
    }
    if (!(p.ready ?? true)) return;
    started = true;
    const watcher = new IntersectionObserver((entries) => {
      if (!entries.some((e) => e.isIntersecting)) return;
      watcher.disconnect();
      void load();
    });
    watcher.observe(box);
    io = watcher;
  });

  const nowS = () => (p.now ? p.now() : Date.now() / 1000);
</script>

<section class="card" aria-labelledby="recent-activity-title" bind:this={box}>
  <div class="card-head">
    <h2 id="recent-activity-title">{t('observe.activity.title')}</h2>
    <span class="grow"></span>
    <a class="audit-link" href={resolve('/(app)/audit')}>{t('observe.activity.auditLink')}</a>
  </div>
  {#if rows}
    {#if rows.length}
      <ul class="list">
        {#each rows as row (row.key)}
          <li class="row">
            <span class="lead {row.tone}"><Icon name={row.icon} /></span>
            <div class="body">
              <div class="text">{row.text}</div>
              <div class="sub muted">{ago(row.ts, nowS())} · {row.source}</div>
            </div>
          </li>
        {/each}
      </ul>
    {:else}
      <p class="muted empty">{t('observe.activity.empty')}</p>
    {/if}
  {:else if failed}
    <p class="muted empty">{t('observe.overview.unavailable')}</p>
  {/if}
</section>

<style>
  .grow {
    flex: 1;
  }
  .audit-link {
    display: inline-flex;
    align-items: center;
    min-height: 44px;
  }
  .list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--b-s3);
  }
  .row {
    display: flex;
    align-items: flex-start;
    gap: var(--b-s3);
    min-width: 0;
  }
  .lead {
    flex: none;
    color: var(--b-ink-2);
  }
  .lead :global(.ms) {
    font-size: 20px;
  }
  .lead.warning {
    color: var(--b-warn);
  }
  .lead.critical {
    color: var(--b-err);
  }
  .body {
    min-width: 0;
  }
  .text {
    overflow-wrap: anywhere;
  }
  .sub {
    font-size: var(--b-t-xs);
    overflow-wrap: anywhere;
  }
  .empty {
    margin: 0;
  }
</style>
