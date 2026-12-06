<script lang="ts">
  import { api, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { formatDateTime } from '#lib/format.ts';
  import { t } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';
  import Banner from './Banner.svelte';

  type UserView = components['schemas']['UserView'];
  type SessionView = components['schemas']['SessionView'];

  let { user, onclose }: { user: UserView; onclose: () => void } = $props();

  let dialog: HTMLDialogElement;
  let sessions = $state<SessionView[] | null>(null);
  let error = $state<string | null>(null);

  const titleId = $props.id();

  onMount(() => {
    dialog.showModal();
    api<SessionView[]>('GET', `/api/users/${encodeURIComponent(user.id)}/sessions`)
      .then((list) => (sessions = list))
      .catch((e) => {
        error = e instanceof ApiFailure ? errorText(e) : t('error.network');
      });
  });
</script>

<dialog class="modal" bind:this={dialog} aria-labelledby={titleId} onclose={onclose}>
  <h2 id={titleId}>{t('users.sessions.title', { name: user.display_name })}</h2>
  {#if error}<Banner kind="error" message={error} />{/if}
  {#if sessions && sessions.length === 0}
    <p class="muted">{t('users.sessions.empty')}</p>
  {:else if sessions}
    <ul class="rows" aria-label={t('users.sessions.list')}>
      {#each sessions as s (s.id)}
        <li>
          <strong>{s.user_agent || t('sessions.unknown')}</strong>
          <span class="muted">
            <span class="mono">{s.ip ?? ''}</span> · {t('sessions.lastSeen', { date: formatDateTime(s.last_seen_at) })}
          </span>
        </li>
      {/each}
    </ul>
  {/if}
  <div class="actions">
    <button type="button" class="btn text" onclick={() => dialog.close()}>{t('users.sessions.close')}</button>
  </div>
</dialog>

<style>
  .rows {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    max-height: 50vh;
    overflow: auto;
  }
  li {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 8px 0;
    border-bottom: 1px solid var(--outline-variant);
  }
  li strong {
    overflow-wrap: anywhere;
  }
  li .muted {
    font-size: var(--fs-label);
  }
</style>
