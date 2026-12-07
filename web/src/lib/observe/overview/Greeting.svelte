<script lang="ts">
  import { Chip } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import type { MetricsSummary } from '../api.ts';
  import { bytes, duration } from '../format.ts';

  type Facts = MetricsSummary['facts'];
  // No hostname, OS or Host-card uptime string here: the M0 Host card below shows those, and frozen
  // e2e locators match them by substring.
  const p: { facts: Facts | null; failed: boolean; now?: Date } = $props();

  const hello = $derived.by(() => {
    const h = (p.now ?? new Date()).getHours();
    if (h < 12) return t('observe.overview.morning');
    if (h < 18) return t('observe.overview.afternoon');
    return t('observe.overview.evening');
  });

  const parts = $derived.by(() => {
    const f = p.facts;
    // Before the first host facts the server reports zeros; show nothing rather than "0 vCPU".
    if (!f || f.cpus <= 0) return [];
    const out = [t('observe.overview.vcpu', { n: f.cpus }), bytes(f.mem_total), t('observe.overview.up', { when: duration(f.uptime_s) })];
    out.push(f.users === 1 ? t('observe.overview.user') : t('observe.overview.users', { n: f.users }));
    const u = f.updates_pending;
    if (u !== null && u !== undefined) {
      out.push(u === 1 ? t('observe.overview.update') : t('observe.overview.updates', { n: u }));
    }
    return out;
  });
</script>

<div class="greet">
  <div class="who">
    <h2 class="hello">{hello}</h2>
    {#if p.facts && parts.length}
      <p class="line muted">
        <span>{parts.join(' · ')}</span>
        {#if p.facts.reboot_required}<Chip>{t('observe.overview.reboot')}</Chip>{/if}
      </p>
    {:else if p.failed}
      <p class="muted">{t('observe.overview.unavailable')}</p>
    {/if}
  </div>
  <span class="hint muted" title={t('observe.live.backgroundHint')}>{t('observe.live.refreshes')}</span>
</div>

<style>
  .greet {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    justify-content: space-between;
    gap: var(--b-s2) var(--b-s4);
    min-width: 0;
  }
  .who {
    min-width: 0;
  }
  .hello {
    margin: 0;
    font-size: 24px;
    font-weight: 400;
  }
  .line {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--b-s2);
    margin: var(--b-s1) 0 0;
    overflow-wrap: anywhere;
  }
  p {
    margin: var(--b-s1) 0 0;
  }
  .hint {
    font-size: var(--b-t-xs);
  }
</style>
