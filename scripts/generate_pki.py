import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from securechat.certs import make_certificate, write_json
from securechat.crypto_primitives import RSAKeyPair, rsa_generate_keypair


def dump_key(path: Path, key: RSAKeyPair):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(key.private_dict(), indent=2), encoding="utf-8")


def build_pki(out_dir: Path, bits: int):
    root_key = rsa_generate_keypair(bits=bits)
    inter_key = rsa_generate_keypair(bits=bits)
    alice_key = rsa_generate_keypair(bits=bits)
    bob_key = rsa_generate_keypair(bits=bits)

    root_subject = "Root-CA"
    inter_subject = "Intermediate-CA"
    alice_subject = "alice"
    bob_subject = "bob"

    root_cert = make_certificate(
        issuer=root_subject,
        subject=root_subject,
        subject_public_key=root_key.public_dict(),
        issuer_private_key=root_key.private_dict(),
        serial=1,
        is_ca=True,
        valid_days=3650,
    )
    inter_cert = make_certificate(
        issuer=root_subject,
        subject=inter_subject,
        subject_public_key=inter_key.public_dict(),
        issuer_private_key=root_key.private_dict(),
        serial=2,
        is_ca=True,
        valid_days=1825,
    )
    alice_cert = make_certificate(
        issuer=inter_subject,
        subject=alice_subject,
        subject_public_key=alice_key.public_dict(),
        issuer_private_key=inter_key.private_dict(),
        serial=1001,
        is_ca=False,
        valid_days=365,
    )
    bob_cert = make_certificate(
        issuer=inter_subject,
        subject=bob_subject,
        subject_public_key=bob_key.public_dict(),
        issuer_private_key=inter_key.private_dict(),
        serial=1002,
        is_ca=False,
        valid_days=365,
    )

    write_json(out_dir / "root" / "cert.json", root_cert)
    dump_key(out_dir / "root" / "key.json", root_key)

    write_json(out_dir / "intermediate" / "cert.json", inter_cert)
    dump_key(out_dir / "intermediate" / "key.json", inter_key)

    write_json(out_dir / "alice" / "cert.json", alice_cert)
    dump_key(out_dir / "alice" / "key.json", alice_key)
    write_json(out_dir / "alice" / "chain.json", [alice_cert, inter_cert])

    write_json(out_dir / "bob" / "cert.json", bob_cert)
    dump_key(out_dir / "bob" / "key.json", bob_key)
    write_json(out_dir / "bob" / "chain.json", [bob_cert, inter_cert])

    write_json(out_dir / "trust" / "root_cert.json", root_cert)


def main():
    parser = argparse.ArgumentParser(description="Generate demo PKI for secure chat")
    parser.add_argument("--out", default="pki", help="Output directory")
    parser.add_argument("--bits", type=int, default=2048, help="RSA key size")
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    build_pki(out_dir=out_dir, bits=args.bits)
    print(f"PKI generated under: {out_dir}")


if __name__ == "__main__":
    main()
