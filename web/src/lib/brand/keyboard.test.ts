import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { installKeyboardOffset } from './keyboard.ts';

class FakeViewport extends EventTarget {
  height = 844;
}

const root = document.documentElement;
let vv: FakeViewport;
let input: HTMLInputElement;
let uninstall: () => void;

function fakeWindow(): Window {
  return {
    innerHeight: 844,
    visualViewport: vv,
    document
  } as unknown as Window;
}

function focus(el: HTMLElement) {
  el.focus();
  el.dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
}
function blur(el: HTMLElement) {
  el.blur();
  el.dispatchEvent(new FocusEvent('focusout', { bubbles: true }));
}

beforeEach(() => {
  vv = new FakeViewport();
  input = document.createElement('input');
  document.body.append(input);
  uninstall = installKeyboardOffset(fakeWindow());
});
afterEach(() => {
  uninstall();
  input.remove();
  root.removeAttribute('style');
});

describe('installKeyboardOffset', () => {
  it('sets_kb_when_focused_and_shrunk_over_120', () => {
    focus(input);
    vv.height = 500;
    vv.dispatchEvent(new Event('resize'));
    expect(root.style.getPropertyValue('--kb')).toBe('344px');
  });

  it('no_kb_when_shrink_under_120', () => {
    focus(input);
    vv.height = 760;
    vv.dispatchEvent(new Event('resize'));
    expect(root.style.getPropertyValue('--kb')).toBe('');
  });

  it('clears_kb_on_blur', () => {
    focus(input);
    vv.height = 500;
    vv.dispatchEvent(new Event('resize'));
    expect(root.style.getPropertyValue('--kb')).toBe('344px');
    blur(input);
    expect(root.style.getPropertyValue('--kb')).toBe('');
  });

  it('clears_kb_and_style_attribute_on_blur', () => {
    focus(input);
    vv.height = 500;
    vv.dispatchEvent(new Event('resize'));
    expect(root.hasAttribute('style')).toBe(true);
    blur(input);
    expect(root.hasAttribute('style')).toBe(false);
  });

  it('ignores_non_text_inputs', () => {
    const box = document.createElement('input');
    box.type = 'checkbox';
    document.body.append(box);
    focus(box);
    vv.height = 500;
    vv.dispatchEvent(new Event('resize'));
    expect(root.style.getPropertyValue('--kb')).toBe('');
    box.remove();
  });

  it('uninstall_removes_listeners', () => {
    uninstall();
    focus(input);
    vv.height = 500;
    vv.dispatchEvent(new Event('resize'));
    expect(root.style.getPropertyValue('--kb')).toBe('');
    expect(root.hasAttribute('style')).toBe(false);
  });

  it('is_a_noop_without_visual_viewport', () => {
    const off = installKeyboardOffset({ innerHeight: 800, document } as unknown as Window);
    expect(typeof off).toBe('function');
    off();
  });
});
