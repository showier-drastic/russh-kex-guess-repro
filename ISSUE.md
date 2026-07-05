# Server aborts KEX instead of ignoring a client's wrong `first_kex_packet_follows` guess when the guessed algorithm is unknown to russh

## Summary

A russh **server** drops the connection during key exchange when a client sends an
optimistic guessed KEX packet (`first_kex_packet_follows = 1`, RFC 4253 §7) for a
KEX algorithm that **russh does not implement**, as long as the client's first
*recognized* algorithm happens to equal the server's first choice.

russh computes "was the client's guess correct?" from a version of the client's
KEX list that has already had all **unknown algorithm names stripped out**. That
stripping hides the client's real first choice, so russh concludes the guess was
correct, does **not** skip the guessed packet, and then tries to parse the guessed
blob as the negotiated algorithm's client key. Parsing fails and the session is
terminated with `Error::Kex`.

This makes russh servers unreachable from **dropbear 2025.89** (and any client
using its `kexguess2` optimistic guessing), because dropbear guesses its first
algorithm `sntrup761x25519-sha512`, which russh does not support, while listing
`mlkem768x25519-sha256` — russh's own first choice — next.

## Environment

- russh 0.62.1 (server), default `Preferred` configuration
- Rust stable
- Real-world trigger: `dropbear_2025.89` client running `dbclient -R ...`

## Reproduction

A self-contained repro is attached (`russh-kex-guess-repro`): a stock russh server
(`src/main.rs`) plus a **raw-socket client** written in Python (`repro_client.py`)
that hand-crafts the exact KEXINIT + guessed packet dropbear sends — no dropbear or
OpenSSH required.

Terminal 1 (server):

```
cargo run -- 2222
```

Terminal 2 (client):

```
python3 repro_client.py 2222
```

Output on 0.62.1:

```
# client
[client] server banner: SSH-2.0-russh_0.62.1
[client] server CLOSED the connection during KEX  =>  BUG reproduced
RESULT: BUG PRESENT — server aborted KEX on an ignorable wrong guess.

# server
[server] session ended with error: Kex
```

The client sends a KEXINIT with:

- `kex_algorithms = sntrup761x25519-sha512, mlkem768x25519-sha256, curve25519-sha256, kex-strict-c-v00@openssh.com`
  (first entry is unknown to russh; second entry equals the server's first choice)
- `first_kex_packet_follows = 1`

followed by a `KEX_ECDH_INIT` (msg 30) for the guessed `sntrup761x25519-sha512`.

## Expected vs. actual

- **Expected:** server negotiates `mlkem768x25519-sha256`, notices the client's
  guessed algorithm (`sntrup761x25519-sha512`) is not the negotiated one, silently
  ignores the guessed packet, and waits for the real `KEX_ECDH_INIT`.
- **Actual:** server treats the wrong guess as correct, parses the guessed blob as
  an ML-KEM client key, fails, and closes the connection with `Error::Kex`.

With a real dropbear client the packet capture shows the server sending its banner +
KEXINIT and then immediately `FIN`-ing, before the client's real (correct)
`KEX_ECDH_INIT` is even sent.

## Root cause

In `src/negotiation.rs`, `read_kex()` builds `_remote_kexes_no_ext` by filtering the
client's KEX name-list, keeping only names that parse into a known `kex::Name`
(unknown algorithms are dropped):

```rust
// src/negotiation.rs:224
let _remote_kexes_no_ext = kex_list
    .iter()
    .filter(|k| {
        kex::Name::try_from(k.as_str())      // <- unknown names (sntrup761…) => Err
            .ok()
            .map(|k| !KEX_EXTENSION_NAMES.contains(&k))
            .unwrap_or(false)                // <- and are therefore filtered OUT
    })
    .collect::<Vec<_>>();
let (kex_both_first, kex_algorithm) = Self::select(   // :233
    &_local_kexes_no_ext,
    &_remote_kexes_no_ext,
    AlgorithmKind::Kex,
)?;
```

`kex_both_first` is meant to answer "is the client's **first** kex algorithm also our
first?" — the condition that decides whether a guessed packet is valid. But because
the unknown `sntrup761x25519-sha512` was removed, `_remote_kexes_no_ext` starts with
`mlkem768x25519-sha256`, which equals the server's first choice, so
`kex_both_first == true`.

That value then feeds the guess decision:

```rust
// src/negotiation.rs:342
ignore_guessed: follows && !(kex_both_first && key_both_first),
```

`follows == true`, `kex_both_first == true`, `key_both_first == true`, so
`ignore_guessed == false`. The server then consumes the guessed sntrup761 packet as
the mlkem768 `KEX_ECDH_INIT` (`server::kex.rs`, `WaitingForDhInit`), `server_dh`
fails on the mismatched key, and the connection is dropped.

The bug is that `first_kex_packet_follows` correctness must be judged against the
client's **actual** first algorithm (the raw list, minus only the ext-info /
strict-kex markers), not against the list with unknown algorithms removed. A guess
for an algorithm the server doesn't even implement is by definition wrong and must
be ignored.

## Suggested fix

When determining `kex_both_first`, compare the client's *actual* first
(non-extension) KEX name against the server's first, without dropping names the
server doesn't recognize. Concretely, compute the guess-correctness flag from the
unfiltered client list (excluding only `KEX_EXTENSION_NAMES`), so that a first
algorithm russh cannot select yields `kex_both_first = false`.

## Workaround (for server operators)

Since russh selects the negotiated algorithm from the *client's* preference order,
the server's ordering only affects the (buggy) `kex_both_first` computation. Putting
any algorithm other than the client's first *recognized* one at the head of the
server's `Preferred::kex` makes `kex_both_first` come out `false`, so the wrong guess
is correctly ignored — without changing which algorithm is negotiated:

```rust
let mut preferred = russh::Preferred::default();
preferred.kex = std::borrow::Cow::Owned(vec![
    russh::kex::CURVE25519,               // first != client's first recognized (mlkem768…)
    russh::kex::MLKEM768X25519_SHA256,    // still offered, still negotiated
    russh::kex::CURVE25519_PRE_RFC_8731,
    russh::kex::EXTENSION_SUPPORT_AS_SERVER,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
]);
```

This is a targeted workaround, not a general fix: it misfires for a client that
sends an optimistic guess whose real first algorithm is exactly the reordered
server-first, so a proper fix in `read_kex()` is preferable.
