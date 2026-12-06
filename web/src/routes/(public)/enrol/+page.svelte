<script lang="ts">
  import { replaceState } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { api, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { createPasskey } from '#lib/auth/webauthn.ts';
  import Banner from '#lib/components/Banner.svelte';
  import RecoveryCodes from '#lib/components/RecoveryCodes.svelte';
  import { t } from '#lib/i18n/en.ts';
  import { leaveGuard } from '#lib/leave-guard.ts';
  import { onMount } from 'svelte';
  import NotFound from '../NotFound.svelte';

  type EnrolInfo = components['schemas']['EnrolInfo'];
  type EnrolPasskeys = components['schemas']['EnrolPasskeys'];
  type PasskeyChallenge = components['schemas']['PasskeyChallenge'];
  type RecoveryCodesBody = components['schemas']['RecoveryCodes'];

  const TOKEN_KEY = 'aio.enrolToken';

  let token = '';
  let phase = $state<'loading' | 'not-found' | 'failed' | 'register' | 'codes' | 'done'>('loading');
  let info = $state<EnrolInfo | null>(null);
  /** The new recovery codes live here and nowhere else; the server only keeps their hashes. */
  let codes = $state<string[]>([]);
  let error = $state<string | null>(null);
  let busy = $state(false);
  let heading = $state<HTMLElement>();

  const added = $derived(info?.passkeys.length ?? 0);

  /** Calls the enrolment API with this tab's token. */
  function call<T>(method: string, path: string, body?: unknown): Promise<T> {
    return api<T>(method, path, body, { headers: { 'x-enrol-token': token } });
  }

  onMount(() => {
    // The new recovery codes are shown once: warn before a reload or close loses them.
    const stopGuard = leaveGuard(() => phase === 'codes');
    void (async () => {
      const fromLink = new URLSearchParams(location.search).get('token');
      if (fromLink) sessionStorage.setItem(TOKEN_KEY, fromLink);
      token = sessionStorage.getItem(TOKEN_KEY) ?? '';
      if (!token) {
        phase = 'not-found';
        return;
      }
      try {
        info = await call<EnrolInfo>('GET', '/api/enrol/info');
        phase = 'register';
      } catch (e) {
        phase = e instanceof ApiFailure && e.status === 404 ? 'not-found' : 'failed';
      }
      // The token must not stay in the address bar, history or a copied URL. This waits for the
      // first answer because SvelteKit's router is not ready to rewrite the URL before then.
      if (fromLink) replaceState(resolve('/(public)/enrol'), {});
    })();
    return stopGuard;
  });

  $effect(() => {
    // Move focus to the new view's heading so keyboard and screen-reader users follow along.
    void phase;
    heading?.focus();
  });

  /** One action: busy while it runs, any failure shown as text. A 404 means the link no longer works. */
  async function run(action: () => Promise<void>) {
    busy = true;
    error = null;
    try {
      await action();
    } catch (e) {
      if (e instanceof ApiFailure && e.status === 404) phase = 'not-found';
      else error = e instanceof ApiFailure ? errorText(e) : t('error.passkeyFailed');
    } finally {
      busy = false;
    }
  }

  function addPasskey() {
    void run(async () => {
      const start = await call<PasskeyChallenge>('POST', '/api/enrol/passkey/start');
      const credential = await createPasskey(start.options);
      const result = await call<EnrolPasskeys>('POST', '/api/enrol/passkey/finish', {
        challenge_id: start.challenge_id,
        credential
      });
      info = { username: info?.username ?? '', passkeys: result.passkeys };
    });
  }

  function finish() {
    void run(async () => {
      codes = (await call<RecoveryCodesBody>('POST', '/api/enrol/finish')).codes;
      phase = 'codes';
    });
  }

  function codesSaved() {
    sessionStorage.removeItem(TOKEN_KEY);
    codes = [];
    // The codes are saved: the guard has nothing left to protect.
    phase = 'done';
  }
</script>

{#if phase === 'loading'}
  <p class="muted">{t('enrol.loading')}</p>
{:else if phase === 'not-found'}
  <NotFound />
{:else if phase === 'failed'}
  <Banner kind="error" message={t('enrol.error.load')} />
{:else if phase === 'codes'}
  <div class="step">
    <h1 tabindex="-1" bind:this={heading}>{t('enrol.codes.title')}</h1>
    <RecoveryCodes {codes} onsaved={codesSaved} />
  </div>
{:else if phase === 'done'}
  <div class="step">
    <div>
      <h1 tabindex="-1" bind:this={heading}>{t('enrol.done.title')}</h1>
      <p class="muted">{t('enrol.done.body')}</p>
    </div>
    <a class="btn filled big" href={resolve('/(public)/signin')}>{t('enrol.signin')}</a>
  </div>
{:else}
  <div class="step">
    {#if error}<Banner kind="error" message={error} />{/if}
    <div>
      <h1 tabindex="-1" bind:this={heading}>{t('enrol.heading', { username: info?.username ?? '' })}</h1>
      <p class="muted">{t('enrol.hint')}</p>
    </div>
    <button type="button" class="btn filled big" disabled={busy} onclick={addPasskey}>
      {t('enrol.create')}
    </button>
    {#if added > 0}<p class="muted" role="status">{t('enrol.added', { n: added })}</p>{/if}
    <button type="button" class="btn tonal big" disabled={busy || added === 0} onclick={finish}>
      {t('enrol.finish')}
    </button>
  </div>
{/if}

<style>
  .step {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  h1 {
    margin: 0 0 6px;
    font-size: 28px;
    font-weight: 400;
  }
  p {
    margin: 0;
  }
  .big {
    height: 48px;
    justify-content: center;
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
