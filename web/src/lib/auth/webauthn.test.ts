import { WebAuthnError } from '@simplewebauthn/browser';
import { describe, expect, it } from 'vitest';
import { passkeyErrorName, passkeyRawName, type PasskeyErrorName } from './webauthn.ts';

describe('passkeyErrorName', () => {
  it('maps_domexception_names', () => {
    const names: PasskeyErrorName[] = [
      'NotAllowedError',
      'AbortError',
      'SecurityError',
      'InvalidStateError',
      'NotSupportedError',
      'ConstraintError'
    ];
    for (const name of names) expect(passkeyErrorName(new DOMException('x', name))).toBe(name);
    expect(passkeyErrorName(new DOMException('x', 'UnknownError'))).toBe('UnknownError');
  });

  it('maps_webauthnerror_cause', () => {
    const e = new WebAuthnError({
      message: 'm',
      code: 'ERROR_PASSTHROUGH_SEE_CAUSE_PROPERTY',
      cause: new DOMException('x', 'NotAllowedError')
    });
    expect(passkeyErrorName(e)).toBe('NotAllowedError');
  });

  it('maps_webauthnerror_codes', () => {
    const cause = new Error('c');
    const mk = (code: ConstructorParameters<typeof WebAuthnError>[0]['code']) =>
      passkeyErrorName(new WebAuthnError({ message: 'm', code, cause }));
    expect(mk('ERROR_CEREMONY_ABORTED')).toBe('AbortError');
    expect(mk('ERROR_INVALID_DOMAIN')).toBe('SecurityError');
    expect(mk('ERROR_INVALID_RP_ID')).toBe('SecurityError');
    expect(mk('ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED')).toBe('InvalidStateError');
    expect(mk('ERROR_AUTHENTICATOR_GENERAL_ERROR')).toBe('Other');
  });

  it('a code inherited from Object.prototype is not a known code', () => {
    for (const code of ['toString', 'constructor', '__proto__', 'hasOwnProperty']) {
      expect(passkeyErrorName({ name: 'WebAuthnError', code })).toBe('Other');
    }
  });

  it('maps the library error for a browser without WebAuthn to NotSupportedError', () => {
    const e = new Error('WebAuthn is not supported in this browser');
    expect(passkeyErrorName(e)).toBe('NotSupportedError');
    expect(passkeyRawName(e)).toBe('NotSupportedError');
    // Any other plain Error stays Other.
    expect(passkeyRawName(new Error('boom'))).toBe('Error');
  });

  it('unknown_is_other', () => {
    expect(passkeyErrorName(new Error('boom'))).toBe('Other');
    expect(passkeyErrorName('nope')).toBe('Other');
    expect(passkeyErrorName(undefined)).toBe('Other');
  });
});
