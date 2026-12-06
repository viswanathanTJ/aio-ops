import { fireEvent, render, screen } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import TypedConfirm from './TypedConfirm.svelte';

describe('TypedConfirm', () => {
  it('enabled only for exact match', async () => {
    const onconfirm = vi.fn();
    render(TypedConfirm, { expected: 'lock me out', label: 'Type to confirm', onconfirm });
    const button = screen.getByRole('button', { name: 'Confirm' });
    const input = screen.getByLabelText('Type to confirm');
    expect(button).toBeDisabled();
    await fireEvent.input(input, { target: { value: 'lock me' } });
    expect(button).toBeDisabled();
    await fireEvent.input(input, { target: { value: 'Lock me out' } });
    expect(button).toBeDisabled();
    await fireEvent.input(input, { target: { value: 'lock me out ' } });
    expect(button).toBeDisabled();
    await fireEvent.input(input, { target: { value: 'lock me out' } });
    expect(button).toBeEnabled();
    await fireEvent.click(button);
    expect(onconfirm).toHaveBeenCalledOnce();
  });
});
