<!--
  A one-time recovery code. After the password step the ticket names the account; from the first
  view the username does (the server needs one or the other).
-->
<script lang="ts">
  import { Button, Field, Note } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import StepHead from '../StepHead.svelte';
  import type { SigninMachine } from './machine.svelte.ts';

  let {
    m,
    username = $bindable(),
    code = $bindable(),
    onsubmit
  }: { m: SigninMachine; username: string; code: string; onsubmit: () => void } = $props();

  function submit(event: SubmitEvent) {
    event.preventDefault();
    onsubmit();
  }
</script>

<StepHead title={t('access.signin.rec.title')} sub={t('access.signin.rec.sub')} left />
<form class="form" onsubmit={submit}>
  {#if !m.hasTicket}
    <Field id="signin-rec-username" label={t('access.signin.pw.username')}>
      <input
        id="signin-rec-username"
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
  {/if}
  <Field id="signin-rec-code" label={t('access.signin.rec.code')}>
    <input
      id="signin-rec-code"
      class="mono"
      type="text"
      inputmode="text"
      autocomplete="off"
      autocapitalize="characters"
      spellcheck="false"
      enterkeyhint="go"
      required
      bind:value={code}
    />
  </Field>
  {#if m.message}<Note kind="bad">{m.message}</Note>{/if}
  <div class="actions">
    <Button type="submit" busy={m.busy} disabled={!m.ready}>{t('access.signin.continue')}</Button>
    <Button variant="link" onclick={() => m.back()}>{t('access.signin.back')}</Button>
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
