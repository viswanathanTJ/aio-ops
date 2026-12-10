<!-- Password and code, step two: the authenticator code. -->
<script lang="ts">
  import { Button, Note } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import StepHead from '../StepHead.svelte';
  import type { SigninMachine } from './machine.svelte.ts';
  import Otp from './Otp.svelte';

  let { m, digits = $bindable(), onsubmit }: { m: SigninMachine; digits: string[]; onsubmit: () => void } = $props();

  function submit(event: SubmitEvent) {
    event.preventDefault();
    onsubmit();
  }
</script>

<StepHead title={t('access.signin.totp.title')} sub={t('access.signin.totp.sub')} />
<form class="form" onsubmit={submit}>
  <Otp bind:digits disabled={m.busy} />
  {#if m.message}<Note kind="bad">{m.message}</Note>{/if}
  <div class="actions">
    <Button type="submit" busy={m.busy} disabled={!m.ready || digits.join('').length < 6}>{t('access.signin.totp.verify')}</Button>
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
