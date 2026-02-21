# Secure CLI Chat with Custom Certificate-Based Key Exchange

This project provides a command-line chat app that implements a custom secure handshake using certificate chains, without TLS.

## Features

- Custom certificate format (JSON) with RSA signatures
- Minimal trust chain:
Root CA -> Intermediate CA -> End-entity cert (`alice`, `bob`)
- Mutual certificate-chain validation on both chat ends
- Custom authenticated key exchange:
Ephemeral Diffie-Hellman + signed handshake + key confirmation
- Encrypted channel:
Encrypt-then-MAC with per-message sequence numbers
- No third-party Python dependencies

## Project Structure

- `securechat/crypto_primitives.py`: RSA, DH, HKDF, EtM primitives
- `securechat/certs.py`: certificate issuance and chain validation
- `securechat/protocol.py`: wire protocol, handshake, session keys, secure channel
- `securechat/chat.py`: CLI server/client runtime
- `scripts/generate_pki.py`: generates root/intermediate/alice/bob cert chain
- `run_chat.py`: app entrypoint

## Protocol Summary (SC1)

1. Client sends `client_hello`:
- nonce
- ephemeral DH public key
- cert chain `[leaf, intermediate]`
- signature by leaf private key over hello payload

2. Server validates chain against trusted root and verifies signature.

3. Server replies `server_hello`:
- nonce
- ephemeral DH public key
- cert chain
- signature by server leaf key over its hello + client hello binding

4. Client validates chain/signature.

5. Both derive shared secret from DH, then derive keys via HKDF:
- client->server encrypt key + MAC key
- server->client encrypt key + MAC key
- finished-key

6. Both exchange `finished` MACs over transcript hash to confirm key agreement.

7. Chat messages use:
- monotonic sequence number
- `Encrypt-then-MAC` over `aad || nonce || ciphertext`

## PKI Generation

Generate demo trust chain and endpoint certificates:

```powershell
python scripts/generate_pki.py --out pki --bits 2048
```

This creates:

- `pki/trust/root_cert.json`
- `pki/alice/{cert.json,key.json,chain.json}`
- `pki/bob/{cert.json,key.json,chain.json}`
- plus root/intermediate artifacts

## Run Chat

Open terminal 1 (server, example `alice`):

```powershell
python run_chat.py server `
  --listen 127.0.0.1:9000 `
  --chain pki/alice/chain.json `
  --key pki/alice/key.json `
  --trust-root pki/trust/root_cert.json `
  --expect-peer bob
```

Open terminal 2 (client, example `bob`):

```powershell
python run_chat.py client `
  --connect 127.0.0.1:9000 `
  --chain pki/bob/chain.json `
  --key pki/bob/key.json `
  --trust-root pki/trust/root_cert.json `
  --expect-peer alice
```

Use `/quit` to exit.

## Security Notes

- This is a custom educational protocol, not a TLS replacement.
- Replay for chat data is mitigated via strict sequence number checks.
- Message tampering is detected via HMAC tags.
- Forward secrecy is provided by ephemeral DH keys per session.
- For production, use audited protocols and libraries.
