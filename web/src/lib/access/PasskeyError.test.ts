import { render, screen } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import { describe, expect, it } from 'vitest';
import { en } from '#lib/i18n/en.ts';
import PasskeyError from './PasskeyError.svelte';

const headline = createRawSnippet(() => ({ render: () => '<span>Could not add</span>' }));

describe('PasskeyError', () => {
  it('PasskeyError_shows_raw_name', () => {
    render(PasskeyError, { error: new DOMException('x', 'NotAllowedError'), mode: 'signin', children: headline });
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('Could not add');
    expect(alert).toHaveTextContent(en['access.passkey.detail.NotAllowedError']);
    expect(alert).toHaveTextContent('Error: NotAllowedError');
  });

  it('shows the error own name for unlisted errors', () => {
    render(PasskeyError, { error: new TypeError('x'), mode: 'register' });
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('Your device reported: TypeError.');
    expect(alert).toHaveTextContent('Error: TypeError');
  });

  it('invalid_state_copy_differs_by_mode', () => {
    const error = new DOMException('x', 'InvalidStateError');
    const reg = render(PasskeyError, { error, mode: 'register' });
    expect(screen.getByRole('alert')).toHaveTextContent(en['access.passkey.detail.InvalidStateError.register']);
    reg.unmount();
    render(PasskeyError, { error, mode: 'signin' });
    expect(screen.getByRole('alert')).toHaveTextContent(en['access.passkey.detail.InvalidStateError.signin']);
  });
});
