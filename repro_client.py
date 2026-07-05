#!/usr/bin/env python3
"""Raw-socket SSH client that reproduces a russh 0.62.1 server KEX bug.

It emulates exactly what dropbear 2025.89 (kexguess2) sends: a KEXINIT whose
first KEX algorithm is unknown to russh (sntrup761x25519-sha512) and whose first
*recognized* algorithm (mlkem768x25519-sha256) equals the server's first choice,
with first_kex_packet_follows = 1, immediately followed by a guessed
KEX_ECDH_INIT for that unknown algorithm.

A correct server must ignore the wrong guess (RFC 4253 §7) and keep waiting.
russh 0.62.1 instead parses the guessed blob as the negotiated ML-KEM key,
fails, and closes the connection with Error::Kex.

Usage:  python3 repro_client.py [PORT]   (default 2222)
"""
import socket
import struct
import sys


def namelist(names):
    """SSH name-list: uint32 length + comma-joined names."""
    s = ",".join(names).encode()
    return struct.pack(">I", len(s)) + s


def frame(payload):
    """Wrap a payload in an unencrypted SSH binary packet (RFC 4253 §6), block size 8."""
    block = 8
    pad = block - ((5 + len(payload)) % block)
    if pad < 4:
        pad += block
    packet_len = 1 + len(payload) + pad
    return struct.pack(">I", packet_len) + bytes([pad]) + payload + b"\x00" * pad


def client_kexinit():
    p = b"\x14"          # SSH_MSG_KEXINIT (20)
    p += b"\x00" * 16    # cookie
    p += namelist([
        "sntrup761x25519-sha512",       # client's true first choice, unknown to russh
        "mlkem768x25519-sha256",        # first choice russh recognizes == server's first
        "curve25519-sha256",
        "kex-strict-c-v00@openssh.com", # dropbear also sends this; not required for the bug
    ])
    p += namelist(["ssh-ed25519"])                      # host key
    p += namelist(["chacha20-poly1305@openssh.com"])    # enc c2s
    p += namelist(["chacha20-poly1305@openssh.com"])    # enc s2c
    p += namelist(["hmac-sha2-256"])                    # mac c2s
    p += namelist(["hmac-sha2-256"])                    # mac s2c
    p += namelist(["none"])                             # comp c2s
    p += namelist(["none"])                             # comp s2c
    p += namelist([])                                   # lang c2s
    p += namelist([])                                   # lang s2c
    p += b"\x01"         # first_kex_packet_follows = TRUE (the optimistic guess)
    p += b"\x00" * 4     # reserved
    return p


def guessed_kex_ecdh_init():
    # KEX_ECDH_INIT (30) for the unknown sntrup761 algorithm. Content is
    # irrelevant: a correct server discards it unread.
    q_c = b"\x42" * 1158  # sntrup761x25519 client key size, != ML-KEM's
    return b"\x1e" + struct.pack(">I", len(q_c)) + q_c


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 2222
    sock = socket.create_connection(("127.0.0.1", port), timeout=3)
    sock.settimeout(2.0)

    # 1. banner exchange
    sock.sendall(b"SSH-2.0-repro_rawclient\r\n")
    banner = b""
    while not banner.endswith(b"\r\n"):
        b = sock.recv(1)
        if not b:
            break
        banner += b
    print(f"[client] server banner: {banner.decode(errors='replace').strip()}")

    # 2. send KEXINIT + the wrong optimistic guess
    sock.sendall(frame(client_kexinit()))
    sock.sendall(frame(guessed_kex_ecdh_init()))

    # 3. detect whether the server dropped us (EOF) or stayed open (correctly
    #    waiting for the real KEX_ECDH_INIT).
    while True:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            print("[client] connection still open after 2s (server is waiting)"
                  "  =>  behaves correctly")
            print("\nRESULT: OK — server correctly ignored the wrong guess.")
            return 0
        if not chunk:
            print("[client] server CLOSED the connection during KEX  =>  BUG reproduced")
            print("\nRESULT: BUG PRESENT — server aborted KEX on an ignorable wrong guess.")
            return 1
        # otherwise it's the server's KEXINIT bytes; keep reading


if __name__ == "__main__":
    sys.exit(main())
