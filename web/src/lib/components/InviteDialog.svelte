<script lang="ts">
  import { api, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { t } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';
  import Banner from './Banner.svelte';
  import Icon from './Icon.svelte';
  import TextField from './TextField.svelte';

  type InviteCreated = components['schemas']['InviteCreated'];
  type InviteRole = components['schemas']['InviteRole'];

  let { oncreated, onclose }: { oncreated: () => void; onclose: () => void } = $props();

  let dialog: HTMLDialogElement;
  let linkInput = $state<HTMLInputElement>();
  let role = $state<InviteRole>('operator');
  let email = $state('');
  let created = $state<InviteCreated | null>(null);
  let error = $state<string | null>(null);
  let busy = $state(false);
  let copied = $state(false);

  const id = $props.id();
  const titleId = `${id}-title`;
  const linkId = `${id}-link`;

  onMount(() => dialog.showModal());

  async function create(event: SubmitEvent) {
    event.preventDefault();
    busy = true;
    error = null;
    try {
      const body: { role: InviteRole; email?: string } = { role };
      const trimmed = email.trim();
      if (trimmed) body.email = trimmed;
      created = await api<InviteCreated>('POST', '/api/invites', body);
      oncreated();
    } catch (e) {
      error = e instanceof ApiFailure ? errorText(e) : t('error.network');
    } finally {
      busy = false;
    }
  }

  async function copy() {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(created.link);
      copied = true;
    } catch {
      // No clipboard access: select the link so it can be copied by hand.
      linkInput?.select();
    }
  }
</script>

<dialog class="modal" bind:this={dialog} aria-labelledby={titleId} onclose={onclose}>
  <h2 id={titleId}>{t('invite.title')}</h2>
  {#if error}<Banner kind="error" message={error} />{/if}

  {#if created}
    <div class="link">
      <label for={linkId}>{t('invite.link')}</label>
      <div class="copy-row">
        <input id={linkId} class="mono" readonly value={created.link} bind:this={linkInput} />
        <button type="button" class="btn tonal" onclick={copy}>
          <Icon name="content_copy" />{copied ? t('invite.copied') : t('invite.copy')}
        </button>
      </div>
    </div>
    <p class="muted">{t('invite.once')}</p>
    <div class="actions">
      <button type="button" class="btn filled" onclick={() => dialog.close()}>{t('invite.done')}</button>
    </div>
  {:else}
    <form onsubmit={create}>
      <fieldset>
        <legend>{t('invite.role')}</legend>
        <label class="pick">
          <input type="radio" name="invite-role" value="operator" bind:group={role} />
          <span>
            <strong>{t('invite.role.operator')}</strong>
            <span class="muted hint">{t('invite.role.operator.hint')}</span>
          </span>
        </label>
        <label class="pick">
          <input type="radio" name="invite-role" value="viewer" bind:group={role} />
          <span>
            <strong>{t('invite.role.viewer')}</strong>
            <span class="muted hint">{t('invite.role.viewer.hint')}</span>
          </span>
        </label>
      </fieldset>
      <TextField label={t('invite.email')} type="email" autocomplete="off" required={false} bind:value={email} />
      <div class="actions">
        <button type="button" class="btn text" onclick={() => dialog.close()}>{t('invite.cancel')}</button>
        <button type="submit" class="btn filled" disabled={busy}>{t('invite.create')}</button>
      </div>
    </form>
  {/if}
</dialog>

<style>
  form {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  fieldset {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin: 0;
    padding: 0;
    border: 0;
  }
  legend {
    padding: 0;
    margin-bottom: 8px;
    font-size: var(--fs-label);
    font-weight: 500;
    color: var(--on-surface-variant);
  }
  .pick {
    display: flex;
    align-items: flex-start;
    gap: 12px;
    padding: 10px 12px;
    border: 1px solid var(--outline-variant);
    border-radius: var(--r-m);
  }
  .pick:has(input:checked) {
    border-color: var(--primary);
  }
  .pick input {
    width: 20px;
    height: 20px;
    margin: 2px 0 0;
  }
  .pick span {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .hint {
    font-size: var(--fs-label);
  }
  .link {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .link label {
    font-size: var(--fs-label);
    font-weight: 500;
    color: var(--on-surface-variant);
  }
  .copy-row {
    display: flex;
    gap: 8px;
    align-items: center;
  }
  .copy-row input {
    flex: 1;
    min-width: 0;
    height: 48px;
    padding: 0 12px;
    border-radius: var(--r-s);
    border: 1px solid var(--outline);
    background: transparent;
    color: var(--on-surface);
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
