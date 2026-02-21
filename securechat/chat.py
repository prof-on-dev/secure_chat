import argparse
import json
import socket
import threading
from pathlib import Path

from .certs import load_chain, load_json
from .protocol import SecureChannel, client_handshake, server_handshake


def parse_addr(value: str):
    host, port = value.rsplit(":", 1)
    return host, int(port)


def load_identity(chain_path: str, key_path: str):
    chain = load_chain(chain_path)
    key = json.loads(Path(key_path).read_text(encoding="utf-8"))
    return chain, key


def chat_loop(channel: SecureChannel):
    stop_event = threading.Event()

    def rx_worker():
        try:
            while not stop_event.is_set():
                message = channel.recv_text()
                print(f"[peer] {message}")
        except Exception as exc:
            if not stop_event.is_set():
                print(f"Receive loop stopped: {exc}")
            stop_event.set()

    t = threading.Thread(target=rx_worker, daemon=True)
    t.start()

    print("Secure chat established. Type messages. Use /quit to exit.")
    try:
        while not stop_event.is_set():
            line = input()
            if line.strip() == "/quit":
                break
            channel.send_text(line)
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        stop_event.set()


def run_server(args):
    trust_root = load_json(args.trust_root)
    my_chain, my_key = load_identity(args.chain, args.key)
    host, port = parse_addr(args.listen)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(1)
        print(f"Listening on {host}:{port}")
        conn, addr = srv.accept()
        with conn:
            print(f"Connection from {addr[0]}:{addr[1]}")
            hs = server_handshake(
                conn,
                my_chain=my_chain,
                my_private_key=my_key,
                trust_root_cert=trust_root,
                expected_peer_subject=args.expect_peer,
            )
            print(
                f"Handshake complete with peer='{hs['peer_subject']}' "
                f"fingerprint={hs['peer_fingerprint']}"
            )
            channel = SecureChannel(conn, hs["keys"])
            chat_loop(channel)


def run_client(args):
    trust_root = load_json(args.trust_root)
    my_chain, my_key = load_identity(args.chain, args.key)
    host, port = parse_addr(args.connect)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((host, port))
        hs = client_handshake(
            sock,
            my_chain=my_chain,
            my_private_key=my_key,
            trust_root_cert=trust_root,
            expected_peer_subject=args.expect_peer,
        )
        print(
            f"Handshake complete with peer='{hs['peer_subject']}' "
            f"fingerprint={hs['peer_fingerprint']}"
        )
        channel = SecureChannel(sock, hs["keys"])
        chat_loop(channel)


def build_parser():
    parser = argparse.ArgumentParser(description="Secure CLI chat (custom cert + key exchange)")
    sub = parser.add_subparsers(dest="mode", required=True)

    server = sub.add_parser("server", help="Run in server/listener mode")
    server.add_argument("--listen", required=True, help="Bind address, e.g. 127.0.0.1:9000")
    server.add_argument("--chain", required=True, help="Path to local chain JSON [leaf, intermediate]")
    server.add_argument("--key", required=True, help="Path to local RSA private key JSON")
    server.add_argument("--trust-root", required=True, help="Path to trusted root cert JSON")
    server.add_argument("--expect-peer", help="Expected peer certificate subject")

    client = sub.add_parser("client", help="Run in client mode")
    client.add_argument("--connect", required=True, help="Server address, e.g. 127.0.0.1:9000")
    client.add_argument("--chain", required=True, help="Path to local chain JSON [leaf, intermediate]")
    client.add_argument("--key", required=True, help="Path to local RSA private key JSON")
    client.add_argument("--trust-root", required=True, help="Path to trusted root cert JSON")
    client.add_argument("--expect-peer", help="Expected peer certificate subject")

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    if args.mode == "server":
        run_server(args)
    else:
        run_client(args)


if __name__ == "__main__":
    main()

