<script lang="ts">
  import { getHost, type HostInfo } from '#lib/api/client.ts';
  import { session } from '#lib/auth/session.svelte.ts';
  import Banner from '#lib/components/Banner.svelte';
  import Slot from '#lib/components/Slot.svelte';
  import { formatUptime } from '#lib/format.ts';
  import { health, loadHealth } from '#lib/health.svelte.ts';
  import { t } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';

  let host = $state<HostInfo | null>(null);
  let hostFailed = $state(false);

  const agent = $derived(health.value?.agent);

  onMount(loadHealth);

  $effect(() => {
    if (agent !== 'up') {
      host = null;
      hostFailed = false;
      return;
    }
    let cancelled = false;
    getHost()
      .then((info) => {
        if (cancelled) return;
        host = info;
        hostFailed = info === null;
      })
      .catch(() => {
        if (!cancelled) hostFailed = true;
      });
    return () => {
      cancelled = true;
    };
  });
</script>

<Slot surface="dashboard-top" ctx={{ role: session.value?.user.role }} />

<section class="card elev">
  <div class="card-head">
    <h2>{t('app.name')}</h2>
    {#if health.value}
      <span class="tag mono">{t('app.version', { version: health.value.version })}</span>
    {/if}
  </div>
</section>

{#if health.unreachable}
  <Banner kind="error" message={t('dashboard.unreachable')} />
{:else if health.value === null}
  <p class="muted">{t('dashboard.loading')}</p>
{:else if agent === 'mismatch'}
  <Banner kind="error" message={t('dashboard.agentMismatch')} />
{:else if agent !== 'up' || hostFailed}
  <Banner kind="error" message={t('dashboard.agentDown')} />
{:else if host}
  <section class="card" aria-labelledby="host-title">
    <div class="card-head"><h2 id="host-title">{t('dashboard.host.title')}</h2></div>
    <dl class="facts">
      <dt>{t('dashboard.host.hostname')}</dt>
      <dd>{host.hostname}</dd>
      <dt>{t('dashboard.host.os')}</dt>
      <dd>{host.os}</dd>
      <dt>{t('dashboard.host.kernel')}</dt>
      <dd class="mono">{host.kernel}</dd>
      <dt>{t('dashboard.host.arch')}</dt>
      <dd class="mono">{host.arch}</dd>
      <dt>{t('dashboard.host.uptime')}</dt>
      <dd>{formatUptime(host.uptime_s)}</dd>
    </dl>
  </section>
{/if}
