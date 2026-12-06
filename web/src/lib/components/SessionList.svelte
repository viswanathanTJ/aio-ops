<script lang="ts">
  import { api, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { formatDateTime } from '#lib/format.ts';
  import { t } from '#lib/i18n/en.ts';
  import Banner from './Banner.svelte';

  type SessionView = components['schemas']['SessionView'];

  let { sessions, onchange }: { sessions: SessionView[]; onchange: () => void } = $props();

  let error = $state<string | null>(null);
  let busy = $state(false);

  async function revoke(s: SessionView) {
    busy = true;
    error = null;
    try {
      await api('DELETE', `/api/me/sessions/${encodeURIComponent(s.id)}`);
      onchange();
    } catch (e) {
      error = e instanceof ApiFailure ? errorText(e) : t('error.network');
    } finally {
      busy = false;
    }
  }
</script>

{#if error}<Banner kind="error" message={error} />{/if}
<ul class="rows" aria-label={t('sessions.list')}>
  {#each sessions as s (s.id)}
    <li>
      <div class="info">
        <strong>{s.user_agent || t('sessions.unknown')}</strong>
        <span class="muted">
          <span class="mono">{s.ip ?? ''}</span> · {t('sessions.lastSeen', { date: formatDateTime(s.last_seen_at) })}
        </span>
      </div>
      {#if s.current}
        <span class="tag">{t('sessions.thisDevice')}</span>
      {:else}
        <button type="button" class="btn text" disabled={busy} onclick={() => revoke(s)}>
          {t('sessions.signOut')}
        </button>
      {/if}
    </li>
  {/each}
</ul>

<style>
  .rows {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  li {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 0;
    border-bottom: 1px solid var(--outline-variant);
  }
  .info {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .info strong {
    overflow-wrap: anywhere;
  }
  .info .muted {
    font-size: var(--fs-label);
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
