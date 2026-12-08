<!--
  Six one-digit boxes for an authenticator code. Typing moves to the next box, Backspace in an empty
  box goes back, and a pasted or autofilled code (spaces allowed) fills every box.
-->
<script lang="ts">
  import { t } from '#lib/i18n/en.ts';

  const LENGTH = 6;

  let { digits = $bindable(), disabled = false }: { digits: string[]; disabled?: boolean } = $props();

  const indices = Array.from({ length: LENGTH }, (_, i) => i);
  const boxes: HTMLInputElement[] = [];

  /** Writes `text`'s digits from box `from` on and focuses the box after the last one written. */
  function fill(from: number, text: string) {
    const got = text.replace(/\D/g, '').slice(0, LENGTH - from);
    const next = [...digits];
    for (const [i, d] of [...got].entries()) next[from + i] = d;
    digits = next;
    boxes[Math.min(from + got.length, LENGTH - 1)]?.focus();
    return got.length;
  }

  function oninput(i: number, event: Event) {
    const el = event.currentTarget as HTMLInputElement;
    const typed = el.value.replace(/\D/g, '');
    if (!typed) {
      digits = digits.map((d, j) => (j === i ? '' : d));
      el.value = '';
      return;
    }
    if (typed.length > 2) {
      // A pasted or autofilled code, maybe next to a digit already in the box: its last six
      // digits are the code, written from the first box.
      const code = typed.slice(-LENGTH);
      if (code.length === LENGTH) digits = Array(LENGTH).fill('');
      fill(code.length === LENGTH ? 0 : i, code);
    } else {
      // A digit typed into a filled box arrives next to the old one: keep only the new one.
      fill(i, typed.length === 2 && digits[i] ? typed.replace(digits[i], '') || typed[1] : typed);
    }
    el.value = digits[i];
  }

  function onkeydown(i: number, event: KeyboardEvent) {
    if (event.key === 'Backspace' && !digits[i] && i > 0) {
      event.preventDefault();
      digits = digits.map((d, j) => (j === i - 1 ? '' : d));
      boxes[i - 1]?.focus();
    } else if (event.key === 'ArrowLeft' && i > 0) {
      event.preventDefault();
      boxes[i - 1]?.focus();
    } else if (event.key === 'ArrowRight' && i < LENGTH - 1) {
      event.preventDefault();
      boxes[i + 1]?.focus();
    }
  }

  function onpaste(event: ClipboardEvent) {
    const text = event.clipboardData?.getData('text') ?? '';
    if (!/\d/.test(text)) return;
    event.preventDefault();
    digits = Array(LENGTH).fill('');
    fill(0, text);
  }
</script>

<div class="otp" role="group" aria-label={t('access.signin.totp.group')}>
  {#each indices as i (i)}
    <input
      bind:this={boxes[i]}
      value={digits[i] ?? ''}
      type="text"
      inputmode="numeric"
      pattern="[0-9]*"
      autocomplete={i === 0 ? 'one-time-code' : 'off'}
      enterkeyhint={i === LENGTH - 1 ? 'done' : 'next'}
      aria-label={t('access.signin.totp.digit', { n: i + 1 })}
      {disabled}
      oninput={(e) => oninput(i, e)}
      onkeydown={(e) => onkeydown(i, e)}
      {onpaste}
      onfocus={(e) => e.currentTarget.select()}
    />
  {/each}
</div>

<style>
  .otp {
    display: flex;
    gap: var(--b-s2);
    justify-content: center;
  }
  .otp input {
    width: 48px;
    height: 56px;
    min-width: 44px;
    box-sizing: border-box;
    padding: 0;
    border-radius: var(--b-r-ctl);
    border: 1px solid var(--b-line);
    background: var(--b-card-2);
    color: var(--b-ink);
    text-align: center;
    font: 500 var(--b-t-lg) var(--b-mono);
    outline: 0;
    transition: opacity var(--dur-1) var(--ease-out);
  }
  .otp input:focus {
    border-color: var(--b-accent);
    box-shadow: 0 0 0 4px var(--b-accent-soft);
  }
  .otp input:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
  .otp input:disabled {
    opacity: 0.6;
  }
  /* A 360 px phone leaves about 278 px: six 44 px boxes with 2 px gaps. */
  @media (max-width: 480px) {
    .otp {
      gap: 2px;
      justify-content: space-between;
    }
    .otp input {
      width: 44px;
      height: 52px;
    }
  }
</style>
