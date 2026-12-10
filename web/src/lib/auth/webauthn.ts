import {
  startAuthentication,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON
} from '@simplewebauthn/browser';

/** Server challenges wrap the WebAuthn options as `{ publicKey }`; the schema types them as an opaque object. */
type Challenge = object;
const publicKey = (c: Challenge) => (c as { publicKey: unknown }).publicKey;

/** Registers a new passkey; the result goes to the server's `finish` call. */
export function createPasskey(options: Challenge) {
  return startRegistration({ optionsJSON: publicKey(options) as PublicKeyCredentialCreationOptionsJSON });
}

/** Answers a sign-in or step-up challenge with an existing passkey. */
export function usePasskey(options: Challenge) {
  return startAuthentication({ optionsJSON: publicKey(options) as PublicKeyCredentialRequestOptionsJSON });
}

export type PasskeyErrorName =
  | 'NotAllowedError'
  | 'AbortError'
  | 'SecurityError'
  | 'InvalidStateError'
  | 'NotSupportedError'
  | 'ConstraintError'
  | 'UnknownError'
  | 'Other';

const KNOWN = new Set<string>([
  'NotAllowedError',
  'AbortError',
  'SecurityError',
  'InvalidStateError',
  'NotSupportedError',
  'ConstraintError',
  'UnknownError'
]);

const CODES: Record<string, PasskeyErrorName> = {
  ERROR_CEREMONY_ABORTED: 'AbortError',
  ERROR_INVALID_DOMAIN: 'SecurityError',
  ERROR_INVALID_RP_ID: 'SecurityError',
  ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED: 'InvalidStateError'
};

/**
 * `@simplewebauthn/browser` throws a plain `Error` with this message when the browser has no WebAuthn
 * at all (`browserSupportsWebAuthn()` is false): that is a `NotSupportedError` in all but name.
 */
const UNSUPPORTED_MESSAGE = 'WebAuthn is not supported in this browser';

const isUnsupported = (e: unknown): boolean => e instanceof Error && e.message === UNSUPPORTED_MESSAGE;

const nameOf = (e: unknown): string | undefined => {
  const n = (e as { name?: unknown } | null | undefined)?.name;
  return typeof n === 'string' ? n : undefined;
};

/** The browser's reason for a failed passkey ceremony, as one of the documented WebAuthn error names. */
export function passkeyErrorName(e: unknown): PasskeyErrorName {
  // Duck-typed on `cause`/`code` (what WebAuthnError carries) so a mocked module still works.
  const cause = nameOf((e as { cause?: unknown } | null | undefined)?.cause);
  if (cause && KNOWN.has(cause)) return cause as PasskeyErrorName;
  const own = nameOf(e);
  if (own && KNOWN.has(own)) return own as PasskeyErrorName;
  const code = (e as { code?: unknown } | null | undefined)?.code;
  if (typeof code === 'string' && Object.hasOwn(CODES, code)) return CODES[code];
  if (isUnsupported(e)) return 'NotSupportedError';
  return 'Other';
}

/** The name to show the person: the browser's own, even when it is not one of the documented set. */
export function passkeyRawName(e: unknown): string {
  if (isUnsupported(e)) return 'NotSupportedError';
  return nameOf((e as { cause?: unknown } | null | undefined)?.cause) ?? nameOf(e) ?? 'Other';
}
