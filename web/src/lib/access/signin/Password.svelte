<!-- Password and code, step one: username and password. -->
<script lang="ts">
  import { Button, Field, Note } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import StepHead from '../StepHead.svelte';
  import type { SigninMachine } from './machine.svelte.ts';

  let {
    m,
    username = $bindable(),
    password = $bindable(),
    onsubmit
  }: { m: SigninMachine; username: string; password: string; onsubmit: () => void } = $props();

  function submit(event: SubmitEvent) {
    event.preventDefault();
    onsubmit();
  }
</script>

<StepHead title={t('access.signin.pw.title')} left />
<form class="form" onsubmit={submit}>
  <Field id="signin-username" label={t('access.signin.pw.username')}>
    <input
      id="signin-username"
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
  <Field id="signin-password" label={t('access.signin.pw.password')}>
    <input
      id="signin-password"
      type="password"
      autocomplete="current-password"
      enterkeyhint="go"
      required
      bind:value={password}
    />
  </Field>
  {#if m.message}<Note kind="bad">{m.message}</Note>{/if}
  <div class="actions">
    <Button type="submit" busy={m.busy} disabled={!m.ready}>{t('access.signin.continue')}</Button>
    <Button variant="link" onclick={() => m.back()}>{t('access.signin.usePasskey')}</Button>
  </div>
</form>

<style>
  .form,
  .actions {
    display: flex;
    flex-direction: column;
  }
  .form {
    gap: var(--b-s5);
  }
  .actions {
    gap: var(--b-s3);
  }
</style>
