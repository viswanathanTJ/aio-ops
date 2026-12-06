<script lang="ts">
  import { api, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { t } from '#lib/i18n/en.ts';
  import Banner from './Banner.svelte';
  import TextField from './TextField.svelte';
  import TypedConfirm from './TypedConfirm.svelte';

  type AllowlistView = components['schemas']['AllowlistView'];

  let { view, onchange }: { view: AllowlistView; onchange: () => void } = $props();

  let cidr = $state('');
  let note = $state('');
  let error = $state<string | null>(null);
  let busy = $state(false);
  /** A change the server refused because it would lock this address out, held until it is confirmed. */
  let blocked = $state<{ send: (confirmSelfBlock: boolean) => Promise<void> } | null>(null);

  /** Sends a change; a 409 asks for a typed confirmation, any other failure is shown. */
  async function attempt(send: (confirmSelfBlock: boolean) => Promise<void>, confirmed: boolean) {
    busy = true;
    error = null;
    try {
      await send(confirmed);
      blocked = null;
      onchange();
    } catch (e) {
      if (e instanceof ApiFailure && e.code === 'self_block' && !confirmed) blocked = { send };
      error = e instanceof ApiFailure ? errorText(e) : t('error.network');
    } finally {
      busy = false;
    }
  }

  function add(event: SubmitEvent) {
    event.preventDefault();
    const body = { cidr: cidr.trim(), note: note.trim() || null };
    void attempt(async (confirm_self_block) => {
      await api('POST', '/api/allowlist', confirm_self_block ? { ...body, confirm_self_block } : body);
      cidr = '';
      note = '';
    }, false);
  }

  function remove(id: string) {
    void attempt(async (confirm) => {
      await api('DELETE', `/api/allowlist/${encodeURIComponent(id)}${confirm ? '?confirm_self_block=true' : ''}`);
    }, false);
  }

  function cancelBlocked() {
    blocked = null;
    error = null;
  }
</script>

<p class="muted">{t('security.allowlist.yourIp', { ip: view.your_ip })}</p>
{#if view.your_ip_is_proxy}<Banner kind="warning" message={t('allowlist.proxyWarning', { ip: view.your_ip })} />{/if}
{#if error}<Banner kind="error" message={error} />{/if}
{#if view.entries.length === 0}
  <p class="muted">{t('security.allowlist.empty')}</p>
{:else}
  <ul class="rows" aria-label={t('security.allowlist.list')}>
    {#each view.entries as entry (entry.id)}
      <li>
        <div class="info">
          <span class="mono">{entry.cidr}</span>
          {#if entry.note}<span class="muted">{entry.note}</span>{/if}
        </div>
        <button type="button" class="btn text" disabled={busy || blocked !== null} onclick={() => remove(entry.id)}>
          {t('passkeys.remove')}<span class="sr-only"> {entry.cidr}</span>
        </button>
      </li>
    {/each}
  </ul>
{/if}
{#if blocked}
  <div class="confirm">
    <p>{t('typed.hint', { expected: view.your_ip })}</p>
    <TypedConfirm
      expected={view.your_ip}
      label={t('security.allowlist.selfBlock.label')}
      onconfirm={() => blocked && void attempt(blocked.send, true)}
    />
    <button type="button" class="btn text" onclick={cancelBlocked}>{t('security.allowlist.selfBlock.cancel')}</button>
  </div>
{:else}
  <form onsubmit={add}>
    <TextField label={t('security.allowlist.cidr')} bind:value={cidr} />
    <TextField label={t('security.allowlist.note')} required={false} bind:value={note} />
    <button type="submit" class="btn filled" disabled={busy}>{t('security.allowlist.add')}</button>
  </form>
{/if}

<style>
  .rows {
    list-style: none;
    margin: 0 0 16px;
    padding: 0;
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
  }
  .info .muted {
    font-size: var(--fs-label);
  }
  form,
  .confirm {
    display: flex;
    flex-direction: column;
    gap: 12px;
    align-items: flex-start;
    margin-top: 16px;
  }
  form :global(.field) {
    align-self: stretch;
  }
  p {
    margin: 0 0 8px;
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
