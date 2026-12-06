<script lang="ts">
  import { api, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { dismissRecoveryBanner } from '#lib/banners.svelte.ts';
  import Banner from '#lib/components/Banner.svelte';
  import PasskeyList from '#lib/components/PasskeyList.svelte';
  import RecoveryCodes from '#lib/components/RecoveryCodes.svelte';
  import SessionList from '#lib/components/SessionList.svelte';
  import TextField from '#lib/components/TextField.svelte';
  import TotpSetup from '#lib/components/TotpSetup.svelte';
  import { t } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';

  type Me = components['schemas']['Me'];
  type SessionView = components['schemas']['SessionView'];
  type RecoveryCodesBody = components['schemas']['RecoveryCodes'];
  type TotpEnrolment = components['schemas']['TotpEnrolment'];

  let me = $state<Me | null>(null);
  let sessions = $state<SessionView[]>([]);
  let loadFailed = $state(false);
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);
  let busy = $state(false);

  let currentPassword = $state('');
  let newPassword = $state('');
  let newCodes = $state<string[] | null>(null);

  async function reloadMe() {
    me = await api<Me>('GET', '/api/me');
  }
  async function reloadSessions() {
    sessions = await api<SessionView[]>('GET', '/api/me/sessions');
  }
  const reload = () => Promise.all([reloadMe(), reloadSessions()]);

  onMount(() => {
    reload().catch(() => (loadFailed = true));
  });

  /** One action: busy while it runs, any failure shown as text. */
  async function run(action: () => Promise<void>) {
    busy = true;
    error = null;
    notice = null;
    try {
      await action();
    } catch (e) {
      // A 401 here is a wrong current password or code (a lost session already left for sign-in).
      error = e instanceof ApiFailure ? errorText(e, 'signin') : t('error.network');
    } finally {
      busy = false;
    }
  }

  function savePassword(event: SubmitEvent) {
    event.preventDefault();
    void run(async () => {
      const body: Record<string, string> = { new_password: newPassword };
      if (me?.has_password) body.current_password = currentPassword;
      await api('POST', '/api/me/password', body);
      currentPassword = '';
      newPassword = '';
      notice = t('password.saved');
      await reloadMe();
    });
  }

  const startTotp = () => api<TotpEnrolment>('POST', '/api/me/totp/start');
  const confirmTotp = (enrolment_id: string, code: string) =>
    api<void>('POST', '/api/me/totp/confirm', { enrolment_id, code });

  function turnOffTotp() {
    void run(async () => {
      await api('DELETE', '/api/me/totp');
      notice = t('password.totp.offDone');
      await reloadMe();
    });
  }

  function generateCodes() {
    void run(async () => {
      newCodes = (await api<RecoveryCodesBody>('POST', '/api/me/recovery-codes/regenerate')).codes;
      // Whatever the sign-in banner said, the count is ten again.
      dismissRecoveryBanner();
    });
  }

  function codesSaved() {
    newCodes = null;
    void reloadMe().catch(() => (loadFailed = true));
  }
</script>

{#if loadFailed}
  <Banner kind="error" message={t('account.error.load')} />
{:else if !me}
  <p class="muted">{t('account.loading')}</p>
{:else}
  {#if error}<Banner kind="error" message={error} />{/if}
  {#if notice}<p class="notice" role="status">{notice}</p>{/if}

  <section class="card" aria-labelledby="profile-title">
    <div class="card-head"><h2 id="profile-title">{t('account.profile.title')}</h2></div>
    <dl class="facts">
      <dt>{t('account.profile.name')}</dt>
      <dd>{me.display_name}</dd>
      <dt>{t('account.profile.username')}</dt>
      <dd class="mono">{me.username}</dd>
      <dt>{t('account.profile.email')}</dt>
      <dd>{me.email || t('account.profile.none')}</dd>
      <dt>{t('account.profile.role')}</dt>
      <dd>{me.role}</dd>
    </dl>
  </section>

  <section class="card" aria-labelledby="passkeys-title">
    <div class="card-head"><h2 id="passkeys-title">{t('passkeys.title')}</h2></div>
    <PasskeyList passkeys={me.passkeys} onchange={() => void reloadMe()} />
  </section>

  <section class="card" aria-labelledby="password-title">
    <div class="card-head"><h2 id="password-title">{t('password.title')}</h2></div>
    <p class="muted">{t('password.hint')}</p>
    <form onsubmit={savePassword}>
      {#if me.has_password}
        <TextField label={t('password.current')} type="password" autocomplete="current-password" bind:value={currentPassword} />
      {/if}
      <TextField label={t('password.new')} type="password" autocomplete="new-password" bind:value={newPassword} />
      <button type="submit" class="btn tonal" disabled={busy}>
        {me.has_password ? t('password.change') : t('password.set')}
      </button>
    </form>
    {#if me.has_password && !me.totp_enabled}
      <div class="totp">
        <TotpSetup start={startTotp} confirm={confirmTotp} ondone={() => void reloadMe()} />
      </div>
    {:else if me.totp_enabled}
      <div class="totp">
        <p role="status">{t('totp.done')}</p>
        <p class="muted">{t('password.totp.offHint')}</p>
        <button type="button" class="btn outlined" disabled={busy} onclick={turnOffTotp}>{t('password.totp.off')}</button>
      </div>
    {/if}
  </section>

  <section class="card" aria-labelledby="recovery-title">
    <div class="card-head"><h2 id="recovery-title">{t('recovery.title')}</h2></div>
    {#if newCodes}
      <RecoveryCodes codes={newCodes} onsaved={codesSaved} />
    {:else}
      <p>{me.recovery_codes_left === 1 ? t('recovery.count.one') : t('recovery.count', { n: me.recovery_codes_left })}</p>
      <p class="muted">{t('recovery.replaces')}</p>
      <button type="button" class="btn tonal" disabled={busy} onclick={generateCodes}>{t('recovery.generate')}</button>
    {/if}
  </section>

  <section class="card" aria-labelledby="sessions-title">
    <div class="card-head"><h2 id="sessions-title">{t('sessions.title')}</h2></div>
    <SessionList {sessions} onchange={() => void reloadSessions()} />
  </section>
{/if}

<style>
  .facts {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 8px 24px;
    margin: 0;
  }
  dt {
    color: var(--on-surface-variant);
  }
  dd {
    margin: 0;
  }
  form {
    display: flex;
    flex-direction: column;
    gap: 12px;
    align-items: flex-start;
    margin-top: 12px;
  }
  form :global(.field) {
    align-self: stretch;
    max-width: 420px;
  }
  .totp {
    display: flex;
    flex-direction: column;
    gap: 12px;
    align-items: flex-start;
    margin-top: 20px;
    padding-top: 16px;
    border-top: 1px solid var(--outline-variant);
  }
  p {
    margin: 0 0 8px;
  }
  .notice {
    color: var(--primary);
    margin: 0;
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
