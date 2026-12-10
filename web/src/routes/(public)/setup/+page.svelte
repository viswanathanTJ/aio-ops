<script lang="ts">
  import { resolve } from '$app/paths';
  import Account from '#lib/access/setup/Account.svelte';
  import Done from '#lib/access/setup/Done.svelte';
  import { createSetupFlow } from '#lib/access/setup/flow.svelte.ts';
  import PasskeyStep from '#lib/access/setup/PasskeyStep.svelte';
  import Recovery from '#lib/access/setup/Recovery.svelte';
  import Welcome from '#lib/access/setup/Welcome.svelte';
  import { api, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { setSignedIn } from '#lib/auth/session.svelte.ts';
  import { createPasskey } from '#lib/auth/webauthn.ts';
  import { BrandShell, Note, Progress, Steps, toast } from '#lib/brand/index.ts';
  import { saveBlob } from '#lib/download.ts';
  import { t } from '#lib/i18n/en.ts';
  import { buildRecoveryKit, KIT_FILENAME } from '#lib/setup/recoveryKit.ts';
  import { onMount, tick } from 'svelte';
  import NotFound from '../NotFound.svelte';

  type SetupState = components['schemas']['SetupStateResponse'];
  type SetupFinished = components['schemas']['SetupFinished'];
  type PasskeyChallenge = components['schemas']['PasskeyChallenge'];
  type RecoveryCodesBody = components['schemas']['RecoveryCodes'];

  const TOKEN_KEY = 'aio.setupToken';
  const ADVANCE_MS = 900;

  const flow = createSetupFlow();
  let token = '';
  let phase = $state<'loading' | 'not-found' | 'failed' | 'ready'>('loading');
  let setup = $state<SetupState | null>(null);
  let busy = $state(false);

  // Account
  let name = $state('');
  let username = $state('');
  let email = $state('');
  let accountError = $state<string | null>(null);

  // Passkey
  let passkeyFailure = $state<unknown>(null);
  let passkeyFailureText = $state<string | null>(null);
  let passkeyCreated = $state(false);
  let advanceTimer: ReturnType<typeof setTimeout> | undefined;

  // Recovery. The codes live here and nowhere else; the server only keeps their hashes.
  let codes = $state<string[]>([]);
  /** An earlier visit acknowledged the codes and downloaded the kit; the codes are gone from this browser. */
  let saved = $state(false);
  /** The codes on screen replaced a set an earlier visit generated (and may have saved). */
  let replaced = $state(false);
  let acked = $state(false);
  let kitSaved = $state(false);
  let serverAck = $state(false);
  let serverKit = $state(false);
  let recoveryError = $state<string | null>(null);
  let syncing: Promise<void> = Promise.resolve();
  const canFinish = $derived(acked && serverAck && serverKit);

  /** The address `finish` saved for the IP layer (null when it saved none). */
  let setupIp = $state<string | null>(null);

  /** Calls the setup API with this tab's token. */
  function call<T>(method: string, path: string, body?: unknown): Promise<T> {
    return api<T>(method, path, body, { headers: { 'x-setup-token': token } });
  }

  async function refresh() {
    setup = await call<SetupState>('GET', '/api/setup/state');
  }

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
   * The text to show for a failed call. A 404 means the link no longer works only when the token
   * itself is gone: then the page turns into not-found and there is nothing to show.
   */
  async function failure(e: unknown): Promise<string | null> {
    if (e instanceof ApiFailure && e.status === 404 && (await tokenGone())) {
      phase = 'not-found';
      return null;
    }
    return e instanceof ApiFailure ? errorText(e) : t('error.network');
  }

  /** Shows the recovery codes. A reload loses them, and the kit can only hold codes the browser has, so a new set replaces the old one. */
  async function prepareRecovery() {
    if (saved || codes.length > 0) return;
    recoveryError = null;
    const hadSet = setup?.recovery_generated ?? false;
    try {
      const fresh = (await call<RecoveryCodesBody>('POST', '/api/setup/recovery/generate')).codes;
      // A new set clears the server's acknowledgement and kit record: start over here too.
      acked = kitSaved = serverAck = serverKit = false;
      replaced = hadSet;
      codes = fresh;
    } catch (e) {
      recoveryError = await failure(e);
    }
  }

  /** Moves to the first screen still to do. */
  function resume(s: SetupState) {
    flow.resumeFrom(s);
    if (flow.step !== 'rec') return;
    if (s.recovery_acknowledged && s.kit_downloaded && codes.length === 0) {
      saved = acked = serverAck = serverKit = true;
    } else {
      void prepareRecovery();
    }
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
        const s = setup!;
        if (s.owner) {
          name = s.owner.display_name;
          username = s.owner.username;
          email = s.owner.email ?? '';
          resume(s);
        }
        phase = 'ready';
      } catch (e) {
        phase = e instanceof ApiFailure && e.status === 404 ? 'not-found' : 'failed';
      }
    })();
    return () => clearTimeout(advanceTimer);
  });

  // Keyboard and screen-reader users follow the move to a new screen.
  let shownStep: string | undefined;
  $effect(() => {
    const step = flow.step;
    if (phase !== 'ready') return;
    if (shownStep !== undefined && shownStep !== step) {
      void tick().then(() => document.querySelector<HTMLElement>(`[data-step="${step}"] h1`)?.focus());
    }
    shownStep = step;
  });

  async function saveOwner() {
    busy = true;
    accountError = null;
    try {
      await call('POST', '/api/setup/owner', {
        username: username.trim(),
        display_name: name.trim(),
        email: email.trim() || null
      });
      await refresh();
      resume(setup!);
    } catch (e) {
      accountError = await failure(e);
    } finally {
      busy = false;
    }
  }

  async function makePasskey() {
    busy = true;
    passkeyFailure = null;
    passkeyFailureText = null;
    try {
      const start = await call<PasskeyChallenge>('POST', '/api/setup/passkey/start');
      let credential: unknown;
      try {
        credential = await createPasskey(start.options);
      } catch (e) {
        passkeyFailure = e;
        return;
      }
      await call('POST', '/api/setup/passkey/finish', { challenge_id: start.challenge_id, credential });
      passkeyCreated = true;
      // The passkey is saved; a failed state refresh must not offer "Try again" for it.
      await refresh().catch(() => {});
      advanceTimer = setTimeout(() => {
        if (flow.step !== 'pk') return;
        flow.next();
        void prepareRecovery();
      }, ADVANCE_MS);
    } catch (e) {
      passkeyFailureText = await failure(e);
    } finally {
      busy = false;
    }
  }

  /** Records the acknowledgement, then the kit: the server takes them in that order only. */
  function syncRecovery(): Promise<void> {
    syncing = syncing.then(async () => {
      try {
        if (acked && !serverAck) {
          await call('POST', '/api/setup/recovery/ack');
          serverAck = true;
        }
        if (kitSaved && serverAck && !serverKit) {
          await call('POST', '/api/setup/recovery/kit-downloaded');
          serverKit = true;
        }
      } catch (e) {
        recoveryError = await failure(e);
      }
    });
    return syncing;
  }

  function acknowledge(checked: boolean) {
    acked = checked;
    recoveryError = null;
    if (checked) void syncRecovery();
  }

  function downloadKit() {
    const text = buildRecoveryKit({ panelUrl: location.origin, username: setup?.owner?.username ?? username.trim(), codes });
    saveBlob(new Blob([text], { type: 'text/plain;charset=utf-8' }), KIT_FILENAME);
    kitSaved = true;
    toast(t('access.setup.recovery.kitDone'));
    void syncRecovery();
  }

  async function copyCodes() {
    try {
      await navigator.clipboard.writeText(codes.join('\n'));
      toast(t('access.setup.recovery.copied'));
    } catch {
      toast(t('access.brand.copyFailed'));
    }
  }

  async function finish() {
    busy = true;
    recoveryError = null;
    try {
      const done = await call<SetupFinished>('POST', '/api/setup/finish');
      setSignedIn(done);
      sessionStorage.removeItem(TOKEN_KEY);
      codes = [];
      setupIp = done.setup_ip;
      flow.next();
    } catch (e) {
      recoveryError = await failure(e);
    } finally {
      busy = false;
    }
  }
</script>

<BrandShell>
  {#if phase === 'loading'}
    <p class="status" role="status">{t('access.setup.loading')}</p>
  {:else if phase === 'not-found'}
    <NotFound />
  {:else if phase === 'failed'}
    <Note kind="bad">{t('access.setup.loadFailed')}</Note>
  {:else}
    {#if flow.progress}
      <Progress
        value={flow.progress.value}
        max={flow.progress.max}
        label={t('access.setup.progress', { n: flow.progress.value, total: flow.progress.max })}
      />
    {/if}
    <Steps current={flow.step} direction={flow.direction}>
      <section data-step="welcome">
        <Welcome onstart={() => flow.next()} />
      </section>
      <section data-step="acct">
        <Account
          bind:name
          bind:username
          bind:email
          {busy}
          error={accountError}
          onsave={saveOwner}
          onback={() => flow.back()}
        />
      </section>
      <section data-step="pk">
        <PasskeyStep
          {busy}
          created={passkeyCreated}
          failure={passkeyFailure}
          failureText={passkeyFailureText}
          oncreate={makePasskey}
          onback={() => flow.back()}
        />
      </section>
      <section data-step="rec">
        <Recovery
          {codes}
          {saved}
          {replaced}
          passkeys={setup?.passkeys.length ?? 0}
          {acked}
          {busy}
          {canFinish}
          error={recoveryError}
          oncopy={copyCodes}
          ondownload={downloadKit}
          onack={acknowledge}
          onfinish={finish}
          onretry={prepareRecovery}
        />
      </section>
      <section data-step="done">
        <Done shown={flow.step === 'done'} ip={setupIp} href={resolve('/(app)')} />
      </section>
    </Steps>
  {/if}
</BrandShell>

<style>
  .status {
    margin: 0;
    color: var(--b-ink-2);
  }
</style>
