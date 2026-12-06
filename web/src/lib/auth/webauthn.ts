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
