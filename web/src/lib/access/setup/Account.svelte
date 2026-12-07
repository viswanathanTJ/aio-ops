<script lang="ts">
  import { Button, Field, Note } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import StepHead from '../StepHead.svelte';

  let {
    name = $bindable(),
    username = $bindable(),
    email = $bindable(),
    busy,
    error,
    onsave,
    onback
  }: {
    name: string;
    username: string;
    email: string;
    busy: boolean;
    error: string | null;
    onsave: () => void;
    onback: () => void;
  } = $props();

  function submit(event: SubmitEvent) {
    event.preventDefault();
    onsave();
  }
</script>

<StepHead title={t('access.setup.account.title')} sub={t('access.setup.account.sub')} left />
<form class="form" onsubmit={submit}>
  <Field id="setup-name" label={t('access.setup.account.name')}>
    <input
      id="setup-name"
      type="text"
      inputmode="text"
      autocomplete="name"
      autocapitalize="words"
      enterkeyhint="next"
      required
      bind:value={name}
    />
  </Field>
  <Field id="setup-username" label={t('access.setup.account.username')}>
    <input
      id="setup-username"
      class="mono"
      type="text"
      inputmode="text"
      autocomplete="username"
      autocapitalize="none"
      spellcheck="false"
      enterkeyhint="next"
      required
      bind:value={username}
    />
  </Field>
  <Field id="setup-email" label={t('access.setup.account.email')} optional>
    <input
      id="setup-email"
      type="email"
      inputmode="email"
      autocomplete="email"
      autocapitalize="none"
      spellcheck="false"
      enterkeyhint="done"
      placeholder={t('access.setup.account.emailPlaceholder')}
      bind:value={email}
    />
  </Field>
  {#if error}<Note kind="bad">{error}</Note>{/if}
  <div class="actions">
    <Button type="submit" {busy}>{t('access.setup.continue')}</Button>
    <Button variant="link" onclick={onback}>{t('access.setup.back')}</Button>
  </div>
</form>

<style>
  .form {
    display: flex;
    flex-direction: column;
    gap: var(--b-s5);
  }
  .actions {
    display: flex;
    flex-direction: column;
    gap: var(--b-s2);
  }
</style>
