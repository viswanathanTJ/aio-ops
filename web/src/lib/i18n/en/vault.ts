// Owned by M3 vault (contracts §h). Other lanes: do not edit.
// Keys must start with `vault.`.
export const vault = {
  'vault.nav': 'Vault',
  'vault.title': 'Vault',
  'vault.loading': 'Loading the Vault.',
  'vault.loadFailed': "Couldn't load the Vault. Reload the page to try again.",
  'vault.empty.title': 'No projects yet',
  'vault.empty.body': 'Apps and the secrets they use will show up here.',
  'vault.empty.blocked': 'Projects and secrets are available once the Vault is ready.',

  'vault.stepup.title': "Verify it's you",
  'vault.stepup.body': "Use your passkey to work with secrets. You won't be asked again for 5 minutes.",
  'vault.stepup.use': 'Use passkey',
  'vault.stepup.cancel': 'Cancel',
  'vault.stepup.loading': 'Getting your passkey ready.',
  'vault.stepup.failed': "That passkey didn't work. Try again.",
  'vault.stepup.passkeySignInOff': 'Passkey sign-in is turned off.',
  'vault.stepup.retry': 'Try again',
  'vault.stepup.noPasskey': 'Secrets need a passkey, not a password or a code.',
  'vault.stepup.noPasskeyLink': 'Add a passkey in My account',

  'vault.banner.notSetUp': 'Run sudo aio-ops vault init on the server to create the Vault key.',
  'vault.banner.notSetUp.hint': 'Then reload this page. Everything else keeps working.',
  'vault.banner.notSetUp.copied': 'Command copied',
  'vault.banner.kit.title': 'Download your recovery kit before saving the first secret.',
  'vault.banner.kit.body': 'Without it, a lost server means every secret is lost.',
  'vault.banner.kit.button': 'Download recovery kit',
  'vault.banner.kit.done': 'Recovery kit downloaded. Keep it somewhere safe, like a password manager.',
  'vault.banner.sealed.wrong':
    'The Vault key on this server does not match. Run sudo aio-ops vault recover with your recovery kit.',
  'vault.banner.sealed.noKey':
    'This server has no Vault key. Restore the key credential, or run sudo aio-ops vault recover with your recovery kit.',
  'vault.banner.sealed.damaged':
    "The Vault's key file is damaged. Run sudo aio-ops vault recover with your recovery kit.",
  'vault.banner.sealed.generic': 'The Vault is sealed. Run sudo aio-ops vault recover with your recovery kit.',
  'vault.banner.starting': 'Vault is starting.',

  'vault.error.kitExists': 'Making a new kit arrives with Vault settings.',
  'vault.error.sealed': 'The Vault is sealed. Run sudo aio-ops vault recover with your recovery kit.',
  'vault.error.notSetUp': "The Vault isn't set up on this server yet.",
  'vault.error.passkeyRequired': 'Secrets need a passkey. Add one in My account.',
  'vault.error.secretsRequired': 'Verify with your passkey and try again.'
} as const;
