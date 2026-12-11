<script lang="ts">
  import { Button, Field, Note } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';
  import {
    createKey,
    setValue,
    SHARED,
    vaultErrorText,
    type VaultKeyView,
    type VaultProjectDetail
  } from './api.ts';
  import { withSecrets } from './stepup.svelte.ts';

  const p: {
    project: Pick<VaultProjectDetail, 'slug' | 'environments' | 'policy'>;
    role: string;
    /** Set to replace values of an existing key instead of adding a key. */
    existing?: VaultKeyView;
    onclose: () => void;
    onsaved: (message: string) => void;
  } = $props();

  const NAME_RULE = /^[A-Za-z][A-Za-z0-9_]{0,127}$/;
  const isOwner = $derived(p.role === 'owner');
  const replacing = $derived(p.existing !== undefined);
  const envs = $derived(p.project.environments);
  /** Environments an Operator may write; an Owner may write them all. */
  const writable = $derived(
    isOwner ? envs : envs.filter((e) => p.project.policy.operator_write_envs.includes(e))
  );

  let dialog: HTMLDialogElement;
  // The form starts from the props once; it is not meant to follow later changes.
  /* svelte-ignore state_referenced_locally */
  let name = $state(p.existing?.name ?? '');
  /* svelte-ignore state_referenced_locally */
  let kind = $state<'secret' | 'plain'>(p.existing?.kind ?? 'secret');
  /* svelte-ignore state_referenced_locally */
  let exposure = $state<'server_only' | 'public'>(p.existing?.exposure ?? 'server_only');
  /* svelte-ignore state_referenced_locally */
  let applies = $state(
    p.role === 'owner' ? SHARED : `env:${p.project.policy.operator_write_envs[0] ?? p.project.environments[0] ?? 'development'}`
  );
  let created = $state(false);
  let values = $state<Record<string, string>>({});
  let revealable = $state(false);
  let rotate = $state('365');
  let nameTouched = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);

  const id = $props.id();
  const titleId = `${id}-title`;

  onMount(() => dialog.showModal());

  const nameBad = $derived(name !== '' && !NAME_RULE.test(name));
  const nameError = $derived(nameBad || (nameTouched && name === '') ? t('vault.add.keyError') : undefined);
  const rotateDays = $derived(rotate.trim() === '' ? null : Number(rotate.trim()));
  const rotateBad = $derived(
    rotateDays !== null && (!Number.isInteger(rotateDays) || rotateDays < 1 || rotateDays > 3650)
  );
  /** Layers the values go to. */
  const targets = $derived(applies === 'each' ? envs : applies.startsWith('env:') ? [applies.slice(4)] : [SHARED]);
  const needsSudo = $derived(!replacing && kind === 'secret' && revealable);

  async function save(e: SubmitEvent) {
    e.preventDefault();
    nameTouched = true;
    if (busy || !NAME_RULE.test(name) || rotateBad) return;
    if (replacing && targets.every((l) => (values[l] ?? '') === '')) {
      error = t('vault.add.valueRequired');
      return;
    }
    busy = true;
    error = null;
    try {
      if (!replacing && !created) {
        await withSecrets(
          () =>
            createKey(p.project.slug, {
              name,
              kind,
              exposure,
              revealable: kind === 'secret' && revealable,
              rotate_after_days: rotateDays
            }),
          { sudo: needsSudo }
        );
        created = true;
      }
      let wrote = 0;
      for (const layer of targets) {
        const value = values[layer] ?? '';
        if (value === '') continue;
        await withSecrets(() => setValue(p.project.slug, name, layer, value));
        wrote += 1;
      }
      values = {};
      p.onsaved(t(wrote === 0 && !replacing ? 'vault.add.savedNoValue' : 'vault.add.saved', { key: name }));
      dialog.close();
    } catch (err) {
      error = created && !replacing ? `${vaultErrorText(err)} ${t('vault.add.partial', { key: name })}` : vaultErrorText(err);
    } finally {
      busy = false;
    }
  }

  // The values never outlive the dialog.
  function closed() {
    values = {};
    p.onclose();
  }
</script>

<dialog class="modal" bind:this={dialog} aria-labelledby={titleId} onclose={closed}>
  <h2 id={titleId}>{replacing ? t('vault.replace.title') : t('vault.add.title')}</h2>
  <form onsubmit={save}>
    {#if writable.length === 0}
      <Note kind="info">{t('vault.add.noWritableEnv')}</Note>
    {/if}
    <Field id="{id}-key" label={t('vault.add.key')} error={nameError}>
      <input
        id="{id}-key"
        class="mono"
        type="text"
        autocomplete="off"
        autocapitalize="characters"
        spellcheck="false"
        inputmode="text"
        enterkeyhint="next"
        placeholder={t('vault.add.keyPlaceholder')}
        readonly={replacing || created}
        bind:value={name}
      />
    </Field>

    {#if !replacing}
      <div class="grid">
        <Field id="{id}-kind" label={t('vault.add.kind')}>
          <select
            id="{id}-kind"
            bind:value={kind}
            onchange={() => {
              if (kind === 'plain') revealable = false;
            }}
          >
            <option value="secret">{t('vault.add.kind.secret')}</option>
            <option value="plain">{t('vault.add.kind.plain')}</option>
          </select>
        </Field>
        <Field id="{id}-exposure" label={t('vault.add.exposure')}>
          <select id="{id}-exposure" aria-describedby="{id}-exposure-help" bind:value={exposure}>
            <option value="server_only">{t('vault.add.exposure.server')}</option>
            <option value="public">{t('vault.add.exposure.public')}</option>
          </select>
        </Field>
      </div>
      <p class="muted help" id="{id}-exposure-help">
        {exposure === 'server_only' ? t('vault.add.exposure.serverHelp') : t('vault.add.exposure.publicHelp')}
      </p>
    {/if}

    <Field id="{id}-applies" label={t('vault.add.applies')}>
      <select id="{id}-applies" bind:value={applies}>
        {#if isOwner}
          <option value={SHARED}>{t('vault.add.applies.shared')}</option>
          {#if envs.length > 1}<option value="each">{t('vault.add.applies.each')}</option>{/if}
        {/if}
        {#each writable as env (env)}
          <option value="env:{env}">{t('vault.add.applies.one', { env })}</option>
        {/each}
      </select>
    </Field>

    {#each targets as layer (layer)}
      <Field id="{id}-v-{layer}" label={applies === 'each' ? t('vault.add.valueFor', { env: layer }) : t('vault.add.value')}>
        <input
          id="{id}-v-{layer}"
          class="mono"
          type="password"
          autocomplete="off"
          spellcheck="false"
          inputmode="text"
          enterkeyhint="done"
          placeholder={t('vault.add.valuePlaceholder')}
          bind:value={values[layer]}
        />
      </Field>
    {/each}

    {#if !replacing && kind === 'secret' && isOwner}
      <label class="switch">
        <input type="checkbox" role="switch" bind:checked={revealable} />
        <span>
          {t('vault.add.revealable')}
          <span class="muted hint">{t('vault.add.revealable.hint')}</span>
        </span>
      </label>
    {/if}

    {#if !replacing}
      <Field id="{id}-rot" label={t('vault.add.rotate')} error={rotateBad ? t('vault.add.rotateError') : undefined}>
        <input id="{id}-rot" type="text" inputmode="numeric" autocomplete="off" enterkeyhint="done" bind:value={rotate} />
      </Field>
    {/if}

    <p class="muted foot">{t('vault.add.footer')}</p>

    {#if error}<p class="err" role="alert">{error}</p>{/if}

    <div class="actions">
      <Button variant="ghost" onclick={() => dialog.close()}>{t('vault.add.cancel')}</Button>
      <Button type="submit" {busy} disabled={writable.length === 0}>{t('vault.add.save')}</Button>
    </div>
  </form>
</dialog>

<style>
  dialog.modal {
    width: min(540px, calc(100vw - 32px));
  }
  form {
    display: flex;
    flex-direction: column;
    gap: var(--b-s4);
  }
  .grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: var(--b-s3);
  }
  @media (max-width: 760px) {
    .grid {
      grid-template-columns: 1fr;
    }
  }
  .switch {
    display: flex;
    align-items: flex-start;
    gap: var(--b-s3);
    min-height: 44px;
    font-size: var(--b-t-sm);
  }
  .switch input {
    width: 24px;
    height: 24px;
    margin: 0;
    flex: 0 0 auto;
  }
  .hint {
    display: block;
    font-size: var(--b-t-xs);
  }
  .foot,
  .help {
    margin: 0;
    font-size: var(--b-t-sm);
  }
  .err {
    margin: 0;
    color: var(--b-err);
    font-size: var(--b-t-sm);
  }
  .actions :global(.b-btn) {
    flex: 1;
  }
  .actions {
    justify-content: stretch;
  }
</style>
