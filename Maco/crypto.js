(function (root, factory) {
  'use strict';
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  if (root && typeof root === 'object') {
    root.MacoCrypto = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const DEFAULT_ITERATIONS = 600000;
  const VAULT_VERSION = 1;

  function getCrypto() {
    const c = globalThis.crypto;
    if (!c || !c.subtle || typeof c.getRandomValues !== 'function') {
      throw new Error(
        'Aquest navegador o entorn no suporta Web Crypto API (cal HTTPS, localhost o Node 20+).'
      );
    }
    return c;
  }

  function bytesToBase64Url(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (typeof Buffer !== 'undefined' && typeof btoa === 'undefined') {
      return Buffer.from(arr)
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/g, '');
    }
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < arr.length; i += chunkSize) {
      const slice = arr.subarray(i, i + chunkSize);
      binary += String.fromCharCode.apply(null, slice);
    }
    return btoa(binary)
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/g, '');
  }

  function base64UrlToBytes(str) {
    if (typeof str !== 'string' || !str.length) {
      throw new Error('Format de dades codificades invàlid.');
    }
    const clean = str.trim().replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (clean.length % 4)) % 4;
    const padded = clean + '='.repeat(padLen);
    if (typeof Buffer !== 'undefined' && typeof atob === 'undefined') {
      const buf = Buffer.from(padded, 'base64');
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    }
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function generateRandomKey() {
    const c = getCrypto();
    const keyBytes = new Uint8Array(32);
    c.getRandomValues(keyBytes);
    return bytesToBase64Url(keyBytes);
  }

  async function deriveAesKey({ mode, key, passphrase, saltBytes, iterations }) {
    const c = getCrypto();
    const encoder = new TextEncoder();

    if (mode === 'link') {
      if (!key || typeof key !== 'string' || !key.trim()) {
        throw new Error('Falta la clau secreta de l\'enllaç (#k=...).');
      }
      const rawKey = base64UrlToBytes(key.trim());
      if (rawKey.length !== 32) {
        throw new Error('La clau secreta no té una longitud vàlida (calen 32 bytes).');
      }
      return c.subtle.importKey('raw', rawKey, { name: 'AES-GCM', length: 256 }, false, [
        'encrypt',
        'decrypt',
      ]);
    }

    if (mode === 'passphrase') {
      const cleanPass = typeof passphrase === 'string' ? passphrase.trim() : '';
      if (!cleanPass) {
        throw new Error('Cal introduir la frase secreta.');
      }
      const baseKey = await c.subtle.importKey(
        'raw',
        encoder.encode(cleanPass),
        'PBKDF2',
        false,
        ['deriveKey']
      );
      return c.subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt: saltBytes,
          iterations,
          hash: 'SHA-256',
        },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    }

    if (mode === 'both') {
      const cleanKey = typeof key === 'string' ? key.trim() : '';
      const cleanPass = typeof passphrase === 'string' ? passphrase.trim() : '';
      if (!cleanKey) {
        throw new Error('Falta la clau secreta de l\'enllaç (#k=...).');
      }
      if (!cleanPass) {
        throw new Error('Cal introduir la frase secreta.');
      }
      const combined = encoder.encode(`${cleanKey}:${cleanPass}`);
      const baseKey = await c.subtle.importKey('raw', combined, 'PBKDF2', false, [
        'deriveKey',
      ]);
      return c.subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt: saltBytes,
          iterations,
          hash: 'SHA-256',
        },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    }

    throw new Error(`Mode de xifratge desconegut: ${String(mode)}`);
  }

  async function encryptVault(payloadObj, options) {
    const opts = options || {};
    const mode = opts.mode || 'link';
    if (mode !== 'link' && mode !== 'passphrase' && mode !== 'both') {
      throw new Error(`Mode de xifratge invàlid: ${String(mode)}`);
    }

    const c = getCrypto();
    const saltBytes = new Uint8Array(16);
    const ivBytes = new Uint8Array(12);
    c.getRandomValues(saltBytes);
    c.getRandomValues(ivBytes);

    const iterations = DEFAULT_ITERATIONS;
    const aesKey = await deriveAesKey({
      mode,
      key: opts.key,
      passphrase: opts.passphrase,
      saltBytes,
      iterations,
    });

    const plaintext = new TextEncoder().encode(JSON.stringify(payloadObj));
    const cipherBuffer = await c.subtle.encrypt(
      { name: 'AES-GCM', iv: ivBytes },
      aesKey,
      plaintext
    );

    return {
      v: VAULT_VERSION,
      mode,
      hint: typeof opts.hint === 'string' ? opts.hint.trim() : '',
      iterations,
      salt: bytesToBase64Url(saltBytes),
      iv: bytesToBase64Url(ivBytes),
      ciphertext: bytesToBase64Url(new Uint8Array(cipherBuffer)),
    };
  }

  async function decryptVault(vaultObj, options) {
    if (!vaultObj || typeof vaultObj !== 'object') {
      throw new Error('El fitxer xifrat no té un format JSON vàlid.');
    }
    if (vaultObj.v !== VAULT_VERSION) {
      throw new Error(`Versió del fitxer no compatible (v=${String(vaultObj.v)}).`);
    }
    const mode = vaultObj.mode;
    if (mode !== 'link' && mode !== 'passphrase' && mode !== 'both') {
      throw new Error(`Mode del fitxer desconegut (${String(mode)}).`);
    }

    const opts = options || {};
    const saltBytes = base64UrlToBytes(vaultObj.salt);
    const ivBytes = base64UrlToBytes(vaultObj.iv);
    const ciphertextBytes = base64UrlToBytes(vaultObj.ciphertext);
    const iterations =
      typeof vaultObj.iterations === 'number' && vaultObj.iterations >= 10000
        ? vaultObj.iterations
        : DEFAULT_ITERATIONS;

    const aesKey = await deriveAesKey({
      mode,
      key: opts.key,
      passphrase: opts.passphrase,
      saltBytes,
      iterations,
    });

    let plainBuffer;
    try {
      plainBuffer = await getCrypto().subtle.decrypt(
        { name: 'AES-GCM', iv: ivBytes },
        aesKey,
        ciphertextBytes
      );
    } catch (_err) {
      throw new Error('Clau o frase secreta incorrecta, o fitxer alterat.');
    }

    const decoded = new TextDecoder().decode(plainBuffer);
    try {
      return JSON.parse(decoded);
    } catch (_err) {
      throw new Error('El contingut desxifrat no és un JSON vàlid.');
    }
  }

  function parseHashParams(hashStr) {
    const raw =
      typeof hashStr === 'string'
        ? hashStr
        : typeof location !== 'undefined'
          ? location.hash
          : '';
    const cleaned = raw.startsWith('#') ? raw.slice(1) : raw;
    const params = new URLSearchParams(cleaned);
    return {
      key: params.get('k') || '',
      preview: params.has('preview') || cleaned === 'preview',
    };
  }

  function buildPrivateUrl(baseUrl, key) {
    const trimmed = (baseUrl || '').trim() || 'https://usuari.github.io/arbre-nadal/';
    const cleanBase = trimmed.split('#')[0].split('?')[0];
    if (!key || !key.trim()) {
      return cleanBase;
    }
    return `${cleanBase}#k=${encodeURIComponent(key.trim())}`;
  }

  return {
    VAULT_VERSION,
    DEFAULT_ITERATIONS,
    bytesToBase64Url,
    base64UrlToBytes,
    generateRandomKey,
    encryptVault,
    decryptVault,
    parseHashParams,
    buildPrivateUrl,
  };
});
