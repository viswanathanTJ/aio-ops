<script lang="ts">
  import { goto } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { api, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { setSignedIn, type SignedIn } from '#lib/auth/session.svelte.ts';
  import { createPasskey } from '#lib/auth/webauthn.ts';
  import Banner from '#lib/components/Banner.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import RecoveryCodes from '#lib/components/RecoveryCodes.svelte';
  import TextField from '#lib/components/TextField.svelte';
  import TotpSetup from '#lib/components/TotpSetup.svelte';
  import TypedConfirm from '#lib/components/TypedConfirm.svelte';
  import { t } from '#lib/i18n/en.ts';
  import { buildRecoveryKit, downloadText, KIT_FILENAME } from '#lib/setup/recoveryKit.ts';
  import Stepper from '#lib/setup/Stepper.svelte';
  import { onMount } from 'svelte';
  import NotFound from '../NotFound.svelte';

  type SetupState = components['schemas']['SetupStateResponse'];
  type PasskeyChallenge = components['schemas']['PasskeyChallenge'];
  type PasskeyList = components['schemas']['PasskeyList'];
  type RecoveryCodesBody = components['schemas']['RecoveryCodes'];
  type TotpEnrolment = components['schemas']['TotpEnrolment'];

  const TOKEN_KEY = 'aio.setupToken';
  const STEPS = [
    t('setup.step.owner'),
    t('setup.step.passkey'),
    t('setup.step.second'),
    t('setup.step.recovery'),
    t('setup.step.kit'),
    t('setup.step.allowlist'),
    t('setup.step.password')
  ];
  const OWNER = 0;
  const PASSKEY = 1;
  const SECOND = 2;
  const CODES = 3;
  const KIT = 4;
  const ALLOWLIST = 5;
  const PASSWORD = 6;

  let token = '';
  let phase = $state<'loading' | 'not-found' | 'failed' | 'ready' | 'done'>('loading');
  let setup = $state<SetupState | null>(null);
  let step = $state(OWNER);
  /** The recovery codes live here and nowhere else; the server only keeps their hashes. */
  let codes = $state<string[]>([]);
  let error = $state<string | null>(null);
  let busy = $state(false);

  let username = $state('');
  let displayName = $state('');
  let email = $state('');
  let choice = $state<'allow_current' | 'ranges' | 'skipped'>('allow_current');
  let ranges = $state('');
  let lockout = $state(false);
  let password = $state('');
  let heading = $state<HTMLElement>();
  let redirectTimer: ReturnType<typeof setTimeout> | undefined;

  const showSecond = $derived((setup?.passkeys.length ?? 0) > 1);

  /** Calls the setup API with this tab's token. */
  function call<T>(method: string, path: string, body?: unknown): Promise<T> {
    return api<T>(method, path, body, { headers: { 'x-setup-token': token } });
  }

  async function refresh() {
    setup = await call<SetupState>('GET', '/api/setup/state');
  }

  function startStep(s: SetupState): number {
    if (!s.owner) return OWNER;
    if (s.passkeys.length === 0) return PASSKEY;
    if (!s.recovery_generated) return SECOND;
    if (!s.kit_downloaded) return CODES;
    if (!s.allowlist_decision) return ALLOWLIST;
    return PASSWORD;
  }

  async function newCodes() {
    codes = (await call<RecoveryCodesBody>('POST', '/api/setup/recovery/generate')).codes;
  }

  onMount(() => {
    void (async () => {
      const fromLink = new URLSearchParams(location.search).get('token');
      if (fromLink) {
        sessionStorage.setItem(TOKEN_KEY, fromLink);
        // The token must not stay in the address bar, history or a copied URL.
        history.replaceState(history.state, '', location.pathname + location.hash);
      }
      token = sessionStorage.getItem(TOKEN_KEY) ?? '';
      if (!token) {
        phase = 'not-found';
        return;
      }
      try {
        await refresh();
        const start = startStep(setup!);
        // A reload after the codes were shown loses them, and the kit can only hold codes the
        // browser has: replace the set with a fresh one (the old set stops working).
        if (start === CODES) await newCodes();
        step = start;
        if (setup!.owner) {
          username = setup!.owner.username;
          displayName = setup!.owner.display_name;
          email = setup!.owner.email ?? '';
        }
        phase = 'ready';
      } catch (e) {
        if (e instanceof ApiFailure && e.status === 404) phase = 'not-found';
        else phase = 'failed';
      }
    })();
    return () => clearTimeout(redirectTimer);
  });

  $effect(() => {
    // Move focus to the new step's heading so keyboard and screen-reader users follow along.
    void step;
    heading?.focus();
  });

  /** Whether the server no longer knows this tab's token (the one call that answers 404 for that alone). */
  async function tokenGone(): Promise<boolean> {
    try {
      await refresh();
      return false;
    } catch (e) {
      return e instanceof ApiFailure && e.status === 404;
    }
  }

  /**
   * One action: busy while it runs, any failure shown as text. A 404 means the link no longer
   * works only when the token itself is gone; any other 404 is shown like any other failure.
   */
  async function run(action: () => Promise<void>) {
    busy = true;
    error = null;
    try {
      await action();
    } catch (e) {
      if (e instanceof ApiFailure && e.status === 404 && (await tokenGone())) phase = 'not-found';
      else error = e instanceof ApiFailure ? errorText(e) : t('error.passkeyFailed');
    } finally {
      busy = false;
    }
  }

  function saveOwner(event: SubmitEvent) {
    event.preventDefault();
    void run(async () => {
      await call('POST', '/api/setup/owner', {
        username: username.trim(),
        display_name: displayName.trim(),
        email: email.trim() || null
      });
      await refresh();
      step = (setup?.passkeys.length ?? 0) > 0 ? SECOND : PASSKEY;
    });
  }

  async function registerPasskey() {
    const start = await call<PasskeyChallenge>('POST', '/api/setup/passkey/start');
    const credential = await createPasskey(start.options);
    await call<PasskeyList>('POST', '/api/setup/passkey/finish', { challenge_id: start.challenge_id, credential });
    await refresh();
  }

  function firstPasskey() {
    void run(async () => {
      await registerPasskey();
      step = SECOND;
    });
  }

  function anotherPasskey() {
    void run(registerPasskey);
  }

  function toCodes() {
    void run(async () => {
      await newCodes();
      step = CODES;
    });
  }

  function codesSaved() {
    void run(async () => {
      await call('POST', '/api/setup/recovery/ack');
      await refresh();
      step = KIT;
    });
  }

  function downloadKit() {
    void run(async () => {
      downloadText(
        KIT_FILENAME,
        buildRecoveryKit({ panelUrl: location.origin, username: setup?.owner?.username ?? username, codes })
      );
      await call('POST', '/api/setup/recovery/kit-downloaded');
      await refresh();
      step = ALLOWLIST;
    });
  }

  async function postAllowlist(confirmSelfBlock: boolean) {
    const body: Record<string, unknown> = { decision: choice };
    if (choice === 'ranges') body.ranges = ranges.split(/[\s,]+/).filter(Boolean);
    if (confirmSelfBlock) body.confirm_self_block = true;
    await call('POST', '/api/setup/allowlist', body);
    lockout = false;
    await refresh();
    step = PASSWORD;
  }

  function saveAllowlist(event: SubmitEvent) {
    event.preventDefault();
    void run(async () => {
      try {
        await postAllowlist(false);
      } catch (e) {
        // The ranges would lock this very address out: ask for a typed confirmation.
        if (e instanceof ApiFailure && e.code === 'self_block' && choice === 'ranges') {
          // The lockout text below already carries the server's wording: show it once.
          lockout = true;
        } else {
          throw e;
        }
      }
    });
  }

  function confirmLockout() {
    void run(() => postAllowlist(true));
  }

  function savePassword(event: SubmitEvent) {
    event.preventDefault();
    void run(async () => {
      await call('POST', '/api/setup/password', { password });
      password = '';
      await refresh();
    });
  }

  const startTotp = () => call<TotpEnrolment>('POST', '/api/setup/totp/start');
  const confirmTotp = (enrolment_id: string, code: string) =>
    call<void>('POST', '/api/setup/totp/confirm', { enrolment_id, code });

  function finish() {
    void run(async () => {
      setSignedIn(await call<SignedIn>('POST', '/api/setup/finish'));
      sessionStorage.removeItem(TOKEN_KEY);
      codes = [];
      phase = 'done';
      redirectTimer = setTimeout(() => void goto(resolve('/(app)')), 1500);
    });
  }
</script>

{#if phase === 'loading'}
  <p class="muted">{t('setup.loading')}</p>
{:else if phase === 'not-found'}
  <NotFound />
{:else if phase === 'failed'}
  <Banner kind="error" message={t('setup.error.load')} />
{:else if phase === 'done'}
  <div class="done" role="status">
    <Icon name="deployed_code" fill />
    <p>{t('setup.complete')}</p>
  </div>
{:else}
  <div class="wizard">
    <Stepper steps={STEPS} current={step} />

    {#if error}<Banner kind="error" message={error} />{/if}

    {#if step === OWNER}
      <form class="step" onsubmit={saveOwner}>
        <div>
          <h1 tabindex="-1" bind:this={heading}>{t('setup.owner.title')}</h1>
          <p class="muted">{t('setup.owner.hint')}</p>
        </div>
        <TextField label={t('setup.owner.username')} autocomplete="username" bind:value={username} focusOnMount />
        <TextField label={t('setup.owner.name')} autocomplete="name" bind:value={displayName} />
        <TextField label={t('setup.owner.email')} type="email" autocomplete="email" required={false} bind:value={email} />
        <button type="submit" class="btn filled big" disabled={busy}>{t('setup.owner.save')}</button>
      </form>
    {:else if step === PASSKEY}
      <div class="step">
        <div>
          <h1 tabindex="-1" bind:this={heading}>{t('setup.passkey.title')}</h1>
          <p class="muted">{t('setup.passkey.hint')}</p>
        </div>
        <button type="button" class="btn filled big" disabled={busy} onclick={firstPasskey}>
          <Icon name="passkey" />{t('setup.passkey.create')}
        </button>
      </div>
    {:else if step === SECOND}
      <div class="step">
        <div>
          <h1 tabindex="-1" bind:this={heading}>{t('setup.second.title')}</h1>
          <p>{t('setup.second.copy')}</p>
        </div>
        <p class="muted" role="status">{t('setup.passkey.added', { n: setup?.passkeys.length ?? 0 })}</p>
        <div class="row">
          <button type="button" class="btn tonal" disabled={busy} onclick={anotherPasskey}>{t('setup.second.add')}</button>
          <button type="button" class="btn {showSecond ? 'filled' : 'text'}" disabled={busy} onclick={toCodes}>
            {showSecond ? t('setup.second.continue') : t('setup.second.skip')}
          </button>
        </div>
      </div>
    {:else if step === CODES}
      <div class="step">
        <h1 tabindex="-1" bind:this={heading}>{t('setup.recovery.title')}</h1>
        <RecoveryCodes {codes} onsaved={codesSaved} />
      </div>
    {:else if step === KIT}
      <div class="step">
        <div>
          <h1 tabindex="-1" bind:this={heading}>{t('setup.kit.title')}</h1>
          <p class="muted">{t('setup.kit.hint')}</p>
        </div>
        <button type="button" class="btn filled big" disabled={busy || codes.length === 0} onclick={downloadKit}>
          {t('setup.kit.download')}
        </button>
      </div>
    {:else if step === ALLOWLIST}
      <div class="step">
        <div>
          <h1 tabindex="-1" bind:this={heading}>{t('setup.allowlist.title')}</h1>
          <p class="muted">{t('setup.allowlist.hint')}</p>
        </div>
        {#if setup?.client_ip_is_proxy}
          <Banner kind="warning" message={t('allowlist.proxyWarning', { ip: setup.client_ip })} />
        {/if}
        <form class="step" onsubmit={saveAllowlist}>
          <fieldset disabled={lockout}>
            <legend class="sr-only">{t('setup.allowlist.title')}</legend>
            <label class="choice">
              <input type="radio" name="allowlist" value="allow_current" bind:group={choice} />
              {t('setup.allowlist.current', { ip: setup?.client_ip ?? '' })}
            </label>
            <label class="choice">
              <input type="radio" name="allowlist" value="ranges" bind:group={choice} />
              {t('setup.allowlist.ranges')}
            </label>
            {#if choice === 'ranges'}
              <label class="ranges">
                <span class="muted">{t('setup.allowlist.rangesLabel')}</span>
                <textarea rows="3" bind:value={ranges} spellcheck="false" required></textarea>
              </label>
            {/if}
            <label class="choice">
              <input type="radio" name="allowlist" value="skipped" bind:group={choice} />
              {t('setup.allowlist.skip')}
            </label>
          </fieldset>
          {#if choice === 'skipped'}
            <Banner kind="warning" message={t('setup.allowlist.skipWarning')} />
          {/if}
          {#if !lockout}
            <button type="submit" class="btn filled big" disabled={busy}>{t('setup.allowlist.save')}</button>
          {/if}
        </form>
        {#if lockout}
          <p>{t('setup.allowlist.lockout', { expected: t('setup.allowlist.lockoutPhrase') })}</p>
          <TypedConfirm
            expected={t('setup.allowlist.lockoutPhrase')}
            label={t('setup.allowlist.lockoutLabel')}
            onconfirm={confirmLockout}
          />
        {/if}
      </div>
    {:else}
      <div class="step">
        <div>
          <h1 tabindex="-1" bind:this={heading}>{t('setup.password.title')}</h1>
          <p class="muted">{t('setup.password.hint')}</p>
        </div>
        {#if !setup?.password_set}
          <form class="step" onsubmit={savePassword}>
            <TextField label={t('setup.password.label')} type="password" autocomplete="new-password" bind:value={password} />
            <button type="submit" class="btn tonal big" disabled={busy}>{t('setup.password.save')}</button>
          </form>
        {:else}
          <p role="status">{t('setup.password.set')}</p>
          {#if setup?.totp_enabled}
            <p role="status">{t('totp.done')}</p>
          {:else}
            <TotpSetup start={startTotp} confirm={confirmTotp} ondone={() => void refresh()} />
          {/if}
        {/if}
      </div>
    {/if}

    <div class="finish">
      <button type="button" class="btn filled big" disabled={busy || !setup?.can_finish} onclick={finish}>
        {t('setup.finish')}
      </button>
      {#if !setup?.can_finish}<p class="muted">{t('setup.finish.hint')}</p>{/if}
    </div>
  </div>
{/if}

<style>
  .wizard,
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
  .row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  fieldset {
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin: 0;
    padding: 0;
    border: 0;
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
  .ranges {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  textarea {
    padding: 12px 16px;
    border-radius: var(--r-s);
    border: 1px solid var(--outline);
    background: transparent;
    color: var(--on-surface);
    font: inherit;
    font-family: var(--mono);
  }
  textarea:focus {
    outline: 2px solid var(--primary);
    outline-offset: -1px;
    border-color: var(--primary);
  }
  .finish {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-top: 8px;
    padding-top: 16px;
    border-top: 1px solid var(--outline-variant);
  }
  .finish p {
    font-size: var(--fs-label);
  }
  .done {
    display: flex;
    align-items: center;
    gap: 12px;
    font-size: var(--fs-title);
    color: var(--primary);
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
