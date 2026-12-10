export function passkeySupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    window.isSecureContext &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    Boolean(navigator.credentials?.create) &&
    Boolean(navigator.credentials?.get)
  );
}

function base64urlToBuf(b64url: string): ArrayBuffer {
  const pad = '='.repeat((4 - (b64url.length % 4)) % 4);
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/') + pad;
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    out[i] = raw.charCodeAt(i);
  }
  return out.buffer;
}

function bufToBase64url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let raw = '';
  for (let i = 0; i < bytes.length; i++) {
    raw += String.fromCharCode(bytes[i]);
  }
  return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

interface RawCredDescriptorJSON {
  type: PublicKeyCredentialType;
  id: string;
  transports?: AuthenticatorTransport[];
}

export interface CreationOptionsEnvelope {
  publicKey: Omit<PublicKeyCredentialCreationOptions, 'challenge' | 'user' | 'excludeCredentials'> & {
    challenge: string;
    user: Omit<PublicKeyCredentialUserEntity, 'id'> & { id: string };
    excludeCredentials?: RawCredDescriptorJSON[];
  };
}

export interface RequestOptionsEnvelope {
  publicKey: Omit<PublicKeyCredentialRequestOptions, 'challenge' | 'allowCredentials'> & {
    challenge: string;
    allowCredentials?: RawCredDescriptorJSON[];
  };
}

export async function createPasskeyCredential(envelope: CreationOptionsEnvelope): Promise<unknown> {
  if (!passkeySupported()) {
    throw new Error('Passkeys require HTTPS (or localhost) in a WebAuthn-capable browser.');
  }
  const pk = envelope.publicKey;
  const cred = (await navigator.credentials.create({
    publicKey: {
      ...pk,
      challenge: base64urlToBuf(pk.challenge),
      user: { ...pk.user, id: base64urlToBuf(pk.user.id) },
      excludeCredentials: pk.excludeCredentials?.map((d) => ({ ...d, id: base64urlToBuf(d.id) })),
    },
  })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error('Passkey registration was cancelled.');
  }
  const resp = cred.response as AuthenticatorAttestationResponse & { getTransports?: () => AuthenticatorTransport[] };
  return {
    id: cred.id,
    rawId: bufToBase64url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    response: {
      attestationObject: bufToBase64url(resp.attestationObject),
      clientDataJSON: bufToBase64url(resp.clientDataJSON),
      transports: typeof resp.getTransports === 'function' ? resp.getTransports() : undefined,
    },
    clientExtensionResults: cred.getClientExtensionResults(),
  };
}

export async function getPasskeyAssertion(envelope: RequestOptionsEnvelope): Promise<unknown> {
  if (!passkeySupported()) {
    throw new Error('Passkeys require HTTPS (or localhost) in a WebAuthn-capable browser.');
  }
  const pk = envelope.publicKey;
  const cred = (await navigator.credentials.get({
    publicKey: {
      ...pk,
      challenge: base64urlToBuf(pk.challenge),
      allowCredentials: pk.allowCredentials?.map((d) => ({ ...d, id: base64urlToBuf(d.id) })),
    },
  })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error('Passkey sign-in was cancelled.');
  }
  const resp = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: bufToBase64url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    response: {
      authenticatorData: bufToBase64url(resp.authenticatorData),
      clientDataJSON: bufToBase64url(resp.clientDataJSON),
      signature: bufToBase64url(resp.signature),
      userHandle: resp.userHandle ? bufToBase64url(resp.userHandle) : undefined,
    },
    clientExtensionResults: cred.getClientExtensionResults(),
  };
}
