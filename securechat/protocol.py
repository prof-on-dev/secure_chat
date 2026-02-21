import json
import socket
import struct
from dataclasses import dataclass
from typing import Dict, Optional

from .certs import cert_fingerprint, validate_chain
from .crypto_primitives import (
    DH_P,
    b64d,
    b64e,
    canonical_json_bytes,
    decrypt_then_verify,
    dh_generate_keypair,
    dh_shared_secret,
    encrypt_then_mac,
    hkdf,
    hmac_sha256,
    int_to_bytes,
    rsa_sign,
    rsa_verify,
    sha256,
)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise ConnectionError("connection closed")
        out += chunk
    return out


def send_packet(sock: socket.socket, payload: Dict):
    data = canonical_json_bytes(payload)
    sock.sendall(struct.pack("!I", len(data)) + data)


def recv_packet(sock: socket.socket) -> Dict:
    raw_len = recv_exact(sock, 4)
    (length,) = struct.unpack("!I", raw_len)
    data = recv_exact(sock, length)
    return json.loads(data.decode("utf-8"))


def handshake_message_bytes(
    role: str,
    nonce_b64: str,
    eph_pub_dec: str,
    chain: list,
    peer_nonce_b64: Optional[str] = None,
    peer_eph_pub_dec: Optional[str] = None,
) -> bytes:
    payload = {
        "role": role,
        "nonce": nonce_b64,
        "eph_pub": eph_pub_dec,
        "chain_fpr": [cert_fingerprint(c) for c in chain],
    }
    if peer_nonce_b64 is not None and peer_eph_pub_dec is not None:
        payload["peer_nonce"] = peer_nonce_b64
        payload["peer_eph_pub"] = peer_eph_pub_dec
    return canonical_json_bytes(payload)


@dataclass
class SessionKeys:
    tx_enc: bytes
    tx_mac: bytes
    rx_enc: bytes
    rx_mac: bytes
    finished_key: bytes
    transcript_hash: bytes


def derive_session_keys(shared_secret: bytes, transcript_hash: bytes, is_client: bool) -> SessionKeys:
    material = hkdf(shared_secret, salt=transcript_hash, info=b"SC1 master", length=160)
    c2s_enc = material[0:32]
    c2s_mac = material[32:64]
    s2c_enc = material[64:96]
    s2c_mac = material[96:128]
    finished_key = material[128:160]
    if is_client:
        return SessionKeys(c2s_enc, c2s_mac, s2c_enc, s2c_mac, finished_key, transcript_hash)
    return SessionKeys(s2c_enc, s2c_mac, c2s_enc, c2s_mac, finished_key, transcript_hash)


def client_handshake(
    sock: socket.socket,
    my_chain: list,
    my_private_key: Dict[str, str],
    trust_root_cert: Dict,
    expected_peer_subject: Optional[str],
) -> Dict:
    eph_priv, eph_pub = dh_generate_keypair()
    client_nonce = b64e(sha256(int_to_bytes(eph_pub) + int_to_bytes(eph_priv))[:16])
    client_hello_to_sign = handshake_message_bytes("client", client_nonce, str(eph_pub), my_chain)
    client_sig = rsa_sign(my_private_key, client_hello_to_sign)

    send_packet(
        sock,
        {
            "type": "client_hello",
            "nonce": client_nonce,
            "eph_pub": str(eph_pub),
            "chain": my_chain,
            "sig": client_sig.hex(),
        },
    )

    server_hello = recv_packet(sock)
    if server_hello.get("type") != "server_hello":
        raise ValueError("expected server_hello")

    server_chain = server_hello["chain"]
    server_validation = validate_chain(server_chain, trust_root_cert, expected_peer_subject)
    server_pub = server_validation.leaf_public_key

    server_hello_signed = handshake_message_bytes(
        "server",
        server_hello["nonce"],
        server_hello["eph_pub"],
        server_chain,
        client_nonce,
        str(eph_pub),
    )
    if not rsa_verify(server_pub, server_hello_signed, bytes.fromhex(server_hello["sig"])):
        raise ValueError("invalid server handshake signature")

    server_eph = int(server_hello["eph_pub"])
    shared_secret = dh_shared_secret(eph_priv, server_eph)
    transcript = sha256(
        canonical_json_bytes(
            {
                "client_hello": {
                    "nonce": client_nonce,
                    "eph_pub": str(eph_pub),
                    "chain_fpr": [cert_fingerprint(c) for c in my_chain],
                },
                "server_hello": {
                    "nonce": server_hello["nonce"],
                    "eph_pub": server_hello["eph_pub"],
                    "chain_fpr": [cert_fingerprint(c) for c in server_chain],
                },
            }
        )
    )
    keys = derive_session_keys(shared_secret, transcript, is_client=True)

    client_finished = hmac_sha256(keys.finished_key, b"client-finished" + transcript).hex()
    send_packet(sock, {"type": "finished", "verify": client_finished})
    server_finished = recv_packet(sock)
    if server_finished.get("type") != "finished":
        raise ValueError("expected finished from server")
    expected = hmac_sha256(keys.finished_key, b"server-finished" + transcript).hex()
    if server_finished.get("verify") != expected:
        raise ValueError("server finished MAC mismatch")

    return {
        "keys": keys,
        "peer_subject": server_validation.leaf_subject,
        "peer_fingerprint": cert_fingerprint(server_validation.leaf_cert),
    }


def server_handshake(
    sock: socket.socket,
    my_chain: list,
    my_private_key: Dict[str, str],
    trust_root_cert: Dict,
    expected_peer_subject: Optional[str],
) -> Dict:
    client_hello = recv_packet(sock)
    if client_hello.get("type") != "client_hello":
        raise ValueError("expected client_hello")

    client_chain = client_hello["chain"]
    client_validation = validate_chain(client_chain, trust_root_cert, expected_peer_subject)
    client_pub = client_validation.leaf_public_key

    client_hello_signed = handshake_message_bytes(
        "client", client_hello["nonce"], client_hello["eph_pub"], client_chain
    )
    if not rsa_verify(client_pub, client_hello_signed, bytes.fromhex(client_hello["sig"])):
        raise ValueError("invalid client handshake signature")

    eph_priv, eph_pub = dh_generate_keypair()
    server_nonce = b64e(sha256(int_to_bytes(eph_pub) + int_to_bytes(eph_priv))[:16])
    server_hello_to_sign = handshake_message_bytes(
        "server",
        server_nonce,
        str(eph_pub),
        my_chain,
        client_hello["nonce"],
        client_hello["eph_pub"],
    )
    server_sig = rsa_sign(my_private_key, server_hello_to_sign)
    send_packet(
        sock,
        {
            "type": "server_hello",
            "nonce": server_nonce,
            "eph_pub": str(eph_pub),
            "chain": my_chain,
            "sig": server_sig.hex(),
        },
    )

    client_eph = int(client_hello["eph_pub"])
    if client_eph <= 1 or client_eph >= DH_P - 1:
        raise ValueError("invalid client DH public value")
    shared_secret = dh_shared_secret(eph_priv, client_eph)
    transcript = sha256(
        canonical_json_bytes(
            {
                "client_hello": {
                    "nonce": client_hello["nonce"],
                    "eph_pub": client_hello["eph_pub"],
                    "chain_fpr": [cert_fingerprint(c) for c in client_chain],
                },
                "server_hello": {
                    "nonce": server_nonce,
                    "eph_pub": str(eph_pub),
                    "chain_fpr": [cert_fingerprint(c) for c in my_chain],
                },
            }
        )
    )
    keys = derive_session_keys(shared_secret, transcript, is_client=False)

    client_finished = recv_packet(sock)
    if client_finished.get("type") != "finished":
        raise ValueError("expected client finished")
    expected_client = hmac_sha256(keys.finished_key, b"client-finished" + transcript).hex()
    if client_finished.get("verify") != expected_client:
        raise ValueError("client finished MAC mismatch")

    server_finished = hmac_sha256(keys.finished_key, b"server-finished" + transcript).hex()
    send_packet(sock, {"type": "finished", "verify": server_finished})

    return {
        "keys": keys,
        "peer_subject": client_validation.leaf_subject,
        "peer_fingerprint": cert_fingerprint(client_validation.leaf_cert),
    }


class SecureChannel:
    def __init__(self, sock: socket.socket, keys: SessionKeys):
        self.sock = sock
        self.keys = keys
        self.tx_seq = 0
        self.rx_seq = 0

    def send_text(self, text: str):
        seq = self.tx_seq
        aad = f"SC1|MSG|{seq}".encode("utf-8")
        payload = encrypt_then_mac(self.keys.tx_enc, self.keys.tx_mac, aad, text.encode("utf-8"))
        packet = {"type": "msg", "seq": seq, **payload}
        send_packet(self.sock, packet)
        self.tx_seq += 1

    def recv_text(self) -> str:
        packet = recv_packet(self.sock)
        if packet.get("type") != "msg":
            raise ValueError("unexpected packet type during chat")
        seq = int(packet["seq"])
        if seq != self.rx_seq:
            raise ValueError(f"unexpected sequence number: {seq}, expected {self.rx_seq}")
        aad = f"SC1|MSG|{seq}".encode("utf-8")
        plaintext = decrypt_then_verify(
            self.keys.rx_enc,
            self.keys.rx_mac,
            aad,
            packet["nonce"],
            packet["ciphertext"],
            packet["tag"],
        )
        self.rx_seq += 1
        return plaintext.decode("utf-8")

