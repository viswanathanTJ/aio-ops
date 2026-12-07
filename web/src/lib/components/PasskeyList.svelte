<script lang="ts">
  import { api, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import PasskeyError from '#lib/access/PasskeyError.svelte';
  import { createPasskey } from '#lib/auth/webauthn.ts';
  import { formatDateTime } from '#lib/format.ts';
  import { t } from '#lib/i18n/en.ts';
  import Banner from './Banner.svelte';
  import Icon from './Icon.svelte';
  import TextField from './TextField.svelte';

  type PasskeyView = components['schemas']['PasskeyView'];
  type PasskeyChallenge = components['schemas']['PasskeyChallenge'];

  let { passkeys, onchange }: { passkeys: PasskeyView[]; onchange: () => void } = $props();

  let error = $state<string | null>(null);
  /** A browser rejection of the passkey prompt; server failures stay in `error`. */
  let passkeyFailure = $state<{ error: unknown } | null>(null);
  let busy = $state(false);
  let renaming = $state<string | null>(null);
  let newName = $state('');

  /** Marks a failure of the browser's passkey prompt, as opposed to a server or network failure. */
  class BrowserRejection {
    reason: unknown;
    constructor(reason: unknown) {
      this.reason = reason;
    }
  }

  /** One action: busy while it runs, any failure shown as text, the list reloaded on success. */
  async function run(action: () => Promise<void>) {
    busy = true;
    error = null;
    passkeyFailure = null;
    try {
      await action();
      onchange();
    } catch (e) {
      if (e instanceof BrowserRejection) passkeyFailure = { error: e.reason };
      else if (e instanceof ApiFailure) error = errorText(e);
      else error = e instanceof Error && e.message === t('sudo.cancelled') ? e.message : t('error.network');
    } finally {
      busy = false;
    }
  }

  function add() {
    void run(async () => {
      const start = await api<PasskeyChallenge>('POST', '/api/me/passkeys/start');
      const credential = await createPasskey(start.options).catch((e: unknown) => {
        throw new BrowserRejection(e);
      });
      await api('POST', '/api/me/passkeys/finish', { challenge_id: start.challenge_id, credential });
    });
  }

  function startRename(p: PasskeyView) {
    renaming = p.id;
    newName = p.name;
  }

  function saveRename(event: SubmitEvent) {
    event.preventDefault();
    const id = renaming;
    if (!id) return;
    void run(async () => {
      await api('PATCH', `/api/me/passkeys/${encodeURIComponent(id)}`, { name: newName.trim() });
      renaming = null;
    });
  }

  function remove(p: PasskeyView) {
    void run(async () => {
      await api('DELETE', `/api/me/passkeys/${encodeURIComponent(p.id)}`);
    });
  }
</script>

{#if passkeys.length === 1}
  <p class="reminder" role="status">{t('passkeys.reminder')}</p>
{/if}
{#if error}<Banner kind="error" message={error} />{/if}
{#if passkeyFailure}<PasskeyError error={passkeyFailure.error} mode="register" />{/if}
<ul class="rows" aria-label={t('passkeys.list')}>
  {#each passkeys as p (p.id)}
    <li>
      {#if renaming === p.id}
        <form onsubmit={saveRename}>
          <TextField label={t('passkeys.rename.label')} bind:value={newName} focusOnMount />
          <button type="submit" class="btn filled" disabled={busy}>{t('passkeys.rename.save')}</button>
          <button type="button" class="btn text" onclick={() => (renaming = null)}>{t('passkeys.rename.cancel')}</button>
        </form>
      {:else}
        <div class="info">
          <strong>{p.name}</strong>
          <span class="muted">
            {t('passkeys.created', { date: formatDateTime(p.created_at) })} ·
            {p.last_used_at ? t('passkeys.lastUsed', { date: formatDateTime(p.last_used_at) }) : t('passkeys.neverUsed')}
          </span>
        </div>
        <button type="button" class="btn text" disabled={busy} onclick={() => startRename(p)}>
          {t('passkeys.rename')}<span class="sr-only"> {p.name}</span>
        </button>
        <button type="button" class="btn text" disabled={busy} onclick={() => remove(p)}>
          {t('passkeys.remove')}<span class="sr-only"> {p.name}</span>
        </button>
      {/if}
    </li>
  {/each}
</ul>
<button type="button" class="btn tonal add" disabled={busy} onclick={add}>
  <Icon name="passkey" />{t('passkeys.add')}
</button>

<style>
  .rows {
    list-style: none;
    margin: 0 0 16px;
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
  .info .muted {
    font-size: var(--fs-label);
  }
  form {
    flex: 1;
    display: flex;
    align-items: flex-end;
    gap: 8px;
    flex-wrap: wrap;
  }
  .reminder {
    margin: 0 0 12px;
    color: var(--on-surface);
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
