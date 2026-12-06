<script lang="ts">
  import { goto } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { api, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { session } from '#lib/auth/session.svelte.ts';
  import { setAllowlistEmpty } from '#lib/banners.svelte.ts';
  import AllowlistEditor from '#lib/components/AllowlistEditor.svelte';
  import Banner from '#lib/components/Banner.svelte';
  import Slot from '#lib/components/Slot.svelte';
  import { t } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';

  type AllowlistView = components['schemas']['AllowlistView'];
  type AuthSettings = components['schemas']['AuthSettings'];

  const isOwner = $derived(session.value?.user.role === 'owner');

  let view = $state<AllowlistView | null>(null);
  let settings = $state<AuthSettings | null>(null);
  let loadFailed = $state(false);
  let error = $state<string | null>(null);
  let busy = $state(false);
  /** Bumped after a refused save so the switches are drawn again from the server's values. */
  let redraw = $state(0);

  async function reloadAllowlist() {
    view = await api<AllowlistView>('GET', '/api/allowlist');
    setAllowlistEmpty(view.entries.length === 0);
  }
  async function reloadSettings() {
    settings = await api<AuthSettings>('GET', '/api/settings/auth');
  }

  onMount(() => {
    // Only owners manage security; anyone else is sent to the dashboard.
    if (!isOwner) {
      void goto(resolve('/(app)'));
      return;
    }
    Promise.all([reloadAllowlist(), reloadSettings()]).catch(() => (loadFailed = true));
  });

  /** Saves the sign-in settings. On a refusal the form goes back to what the server has. */
  async function save(next: AuthSettings) {
    busy = true;
    error = null;
    try {
      settings = await api<AuthSettings>('PUT', '/api/settings/auth', next);
    } catch (e) {
      error = e instanceof ApiFailure ? errorText(e) : t('error.network');
      await reloadSettings().catch(() => undefined);
      redraw += 1;
    } finally {
      busy = false;
    }
  }

  function setScope(allowlist_scope: AuthSettings['allowlist_scope']) {
    if (settings && settings.allowlist_scope !== allowlist_scope) void save({ ...settings, allowlist_scope });
  }

  function setMethod(method: keyof AuthSettings['methods'], on: boolean) {
    if (settings) void save({ ...settings, methods: { ...settings.methods, [method]: on } });
  }
</script>

{#if !isOwner}
  <!-- redirecting -->
{:else if loadFailed}
  <Banner kind="error" message={t('account.error.load')} />
{:else if !view || !settings}
  <p class="muted">{t('account.loading')}</p>
{:else}
  {#if error}<Banner kind="error" message={error} />{/if}

  <section class="card" aria-labelledby="allowlist-title">
    <div class="card-head"><h2 id="allowlist-title">{t('security.allowlist.title')}</h2></div>
    <AllowlistEditor {view} onchange={() => void reloadAllowlist()} />
  </section>

  {#key redraw}
  <section class="card" aria-labelledby="scope-title">
    <fieldset>
      <legend id="scope-title">{t('security.scope.title')}</legend>
      <label class="choice">
        <input
          type="radio"
          name="scope"
          checked={settings.allowlist_scope === 'panel'}
          disabled={busy}
          onchange={() => setScope('panel')}
        />
        {t('security.scope.panel')}
      </label>
      <label class="choice">
        <input
          type="radio"
          name="scope"
          checked={settings.allowlist_scope === 'sensitive_only'}
          disabled={busy}
          onchange={() => setScope('sensitive_only')}
        />
        {t('security.scope.sensitive')}
      </label>
    </fieldset>
  </section>

  <section class="card" aria-labelledby="methods-title">
    <fieldset>
      <legend id="methods-title">{t('security.methods.title')}</legend>
      <label class="choice">
        <input
          type="checkbox"
          role="switch"
          checked={settings.methods.passkey}
          disabled={busy}
          onchange={(e) => setMethod('passkey', e.currentTarget.checked)}
        />
        {t('security.methods.passkey')}
      </label>
      <label class="choice">
        <input
          type="checkbox"
          role="switch"
          checked={settings.methods.password_totp}
          disabled={busy}
          onchange={(e) => setMethod('password_totp', e.currentTarget.checked)}
        />
        {t('security.methods.password')}
      </label>
    </fieldset>
  </section>
  {/key}

  <Slot surface="security" ctx={{}} />
{/if}

<style>
  fieldset {
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin: 0;
    padding: 0;
    border: 0;
  }
  legend {
    padding: 0;
    margin-bottom: 12px;
    font-size: var(--fs-title);
    font-weight: 500;
  }
  .choice {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: var(--fs-title);
  }
  .choice input {
    width: 20px;
    height: 20px;
  }
</style>
