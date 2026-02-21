import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Tuple


RFC3526_GROUP14_PRIME_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08"
    "8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD"
    "3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E"
    "7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899F"
    "A5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C"
    "62F356208552BB9ED529077096966D670C354E4ABC9804F174"
    "6C08CA237327FFFFFFFFFFFFFFFF"
)


DH_P = int(RFC3526_GROUP14_PRIME_HEX, 16)
DH_G = 2


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def isoformat_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso_z(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value).astimezone(timezone.utc)


def canonical_json_bytes(obj: Dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac_sha256(prk, t + info + bytes([counter]))
        out += t
        counter += 1
    return out[:length]


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hkdf_extract(salt, ikm)
    return hkdf_expand(prk, info, length)


def int_to_bytes(n: int, size: int = None) -> bytes:
    if n == 0:
        raw = b"\x00"
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if size is None:
        return raw
    if len(raw) > size:
        raise ValueError("integer too large for requested size")
    return raw.rjust(size, b"\x00")


def bytes_to_int(data: bytes) -> int:
    return int.from_bytes(data, "big")


def gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def egcd(a: int, b: int):
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def modinv(a: int, m: int) -> int:
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("no modular inverse")
    return x % m


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        witness = True
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                witness = False
                break
        if witness:
            return False
    return True


def generate_prime(bits: int) -> int:
    while True:
        n = secrets.randbits(bits)
        n |= (1 << (bits - 1))
        n |= 1
        if is_probable_prime(n):
            return n


@dataclass
class RSAKeyPair:
    n: int
    e: int
    d: int
    p: int
    q: int

    def public_dict(self) -> Dict[str, str]:
        return {"n": str(self.n), "e": str(self.e)}

    def private_dict(self) -> Dict[str, str]:
        return {
            "n": str(self.n),
            "e": str(self.e),
            "d": str(self.d),
            "p": str(self.p),
            "q": str(self.q),
        }


def rsa_generate_keypair(bits: int = 2048, e: int = 65537) -> RSAKeyPair:
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) == 1:
            d = modinv(e, phi)
            n = p * q
            return RSAKeyPair(n=n, e=e, d=d, p=p, q=q)


def rsa_public_from_dict(key: Dict[str, str]) -> Tuple[int, int]:
    return int(key["n"]), int(key["e"])


def rsa_private_from_dict(key: Dict[str, str]) -> Tuple[int, int, int]:
    return int(key["n"]), int(key["e"]), int(key["d"])


def rsa_fdh(message: bytes, n: int) -> int:
    k = (n.bit_length() + 7) // 8
    out = b""
    c = 0
    while len(out) < k + 32:
        out += sha256(b"FDH-SC1" + c.to_bytes(4, "big") + message)
        c += 1
    return bytes_to_int(out[:k]) % n


def rsa_sign(private_key: Dict[str, str], message: bytes) -> bytes:
    n, _, d = rsa_private_from_dict(private_key)
    m = rsa_fdh(message, n)
    s = pow(m, d, n)
    k = (n.bit_length() + 7) // 8
    return int_to_bytes(s, k)


def rsa_verify(public_key: Dict[str, str], message: bytes, signature: bytes) -> bool:
    n, e = rsa_public_from_dict(public_key)
    s = bytes_to_int(signature)
    if s <= 0 or s >= n:
        return False
    m = pow(s, e, n)
    expected = rsa_fdh(message, n)
    return hmac.compare_digest(int_to_bytes(m), int_to_bytes(expected))


def dh_generate_keypair() -> Tuple[int, int]:
    priv = secrets.randbelow(DH_P - 3) + 2
    pub = pow(DH_G, priv, DH_P)
    return priv, pub


def dh_shared_secret(private: int, peer_public: int) -> bytes:
    if peer_public <= 1 or peer_public >= DH_P - 1:
        raise ValueError("invalid DH public value")
    shared = pow(peer_public, private, DH_P)
    size = (DH_P.bit_length() + 7) // 8
    return int_to_bytes(shared, size)


def stream_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < len(data):
        block = hmac_sha256(key, nonce + counter.to_bytes(8, "big"))
        out.extend(block)
        counter += 1
    return bytes(a ^ b for a, b in zip(data, out[: len(data)]))


def encrypt_then_mac(key_enc: bytes, key_mac: bytes, aad: bytes, plaintext: bytes) -> Dict[str, str]:
    nonce = secrets.token_bytes(16)
    ciphertext = stream_xor(key_enc, nonce, plaintext)
    tag = hmac_sha256(key_mac, aad + nonce + ciphertext)
    return {"nonce": b64e(nonce), "ciphertext": b64e(ciphertext), "tag": b64e(tag)}


def decrypt_then_verify(
    key_enc: bytes, key_mac: bytes, aad: bytes, nonce_b64: str, ciphertext_b64: str, tag_b64: str
) -> bytes:
    nonce = b64d(nonce_b64)
    ciphertext = b64d(ciphertext_b64)
    tag = b64d(tag_b64)
    expected = hmac_sha256(key_mac, aad + nonce + ciphertext)
    if not hmac.compare_digest(tag, expected):
        raise ValueError("message authentication failed")
    return stream_xor(key_enc, nonce, ciphertext)

