/**
 * On-screen keyboard offset. While a text field is focused and the visual viewport has shrunk by
 * more than 120px (the keyboard, not browser chrome), `--kb` on <html> holds that height so sheets
 * and sticky bars can stay clear of it. The property is removed again on blur, and the `style`
 * attribute with it when nothing else lives there, so the DOM returns to its untouched state.
 */
const THRESHOLD = 120;
const TEXT_FIELD = 'input, textarea, select, [contenteditable]:not([contenteditable="false"])';
const NON_TEXT_INPUT = 'input[type=checkbox], input[type=radio], input[type=button], input[type=submit], input[type=reset]';

function isTextField(el: Element | null): el is HTMLElement {
  return !!el && el.matches(TEXT_FIELD) && !el.matches(NON_TEXT_INPUT);
}

export function installKeyboardOffset(win: Window = window): () => void {
  const vv = win.visualViewport;
  if (!vv) return () => {};
  const doc = win.document;
  const root = doc.documentElement;
  let applied = false;

  function clear() {
    if (!applied) return;
    applied = false;
    root.style.removeProperty('--kb');
    if (root.style.length === 0) root.removeAttribute('style');
  }

  function update(field: Element | null) {
    const shrink = Math.round(win.innerHeight - vv!.height);
    if (isTextField(field) && shrink > THRESHOLD) {
      root.style.setProperty('--kb', `${shrink}px`);
      if (!applied) {
        applied = true;
        if (typeof field.scrollIntoView === 'function') field.scrollIntoView({ block: 'center' });
      }
    } else {
      clear();
    }
  }

  const onFocusIn = (e: Event) => update(e.target as Element | null);
  const onFocusOut = () => clear();
  const onResize = () => update(doc.activeElement);

  doc.addEventListener('focusin', onFocusIn);
  doc.addEventListener('focusout', onFocusOut);
  vv.addEventListener('resize', onResize);
  return () => {
    doc.removeEventListener('focusin', onFocusIn);
    doc.removeEventListener('focusout', onFocusOut);
    vv.removeEventListener('resize', onResize);
    clear();
  };
}
