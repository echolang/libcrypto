# libcrypto

Echo's standard library has files, strings, and a hashmap hash. It does not have cryptography. Session tokens, password hashes, signed payloads, a message you can hand to another process without it being silently rewritten: you still need those. This module is that missing piece.

Authenticated encryption, signatures, key exchange, BLAKE2b, and Argon2id come from [Monocypher](https://monocypher.org), vendored under `c/` and compiled with the module. SHA-256, SHA-1, MD5, HMAC-SHA256, HMAC-SHA1, hex, and the constant-time compare are pure Echo. Randomness comes from libc. There is no OpenSSL to install, and there is no libsodium. The C travels with the module.

I picked Monocypher's set on purpose: XChaCha20-Poly1305, Ed25519, X25519, BLAKE2b, Argon2id. The boring, boringly correct modern ones. If a protocol wants you to encrypt with AES-GCM or sign with RSA, this is not the library.

The one exception is checking signatures other people made. Security keys, passkeys and token issuers sign with ES256 (ECDSA on P-256) and RS256 (RSA), and you do not get to pick. So there is `verifyEs256` and `verifyRs256`, and nothing that signs with them.

## A complete pass

Let's lock a message under a key and get it back, so the rest of the page has somewhere to sit:

```echo
use crypto::{secretKey, seal, open};

string $key = guard secretKey() else {
    die('no randomness');
}

string $sealed = guard seal($key, 'attack at dawn', 'user:42') else {
    die('seal failed');
}

string $plain = guard open($key, $sealed, 'user:42') else {
    die('forged or truncated');
}

echo $plain;
```

That is the whole shape: a 32 byte key, `seal`, `open`. The associated data `'user:42'` is not encrypted and not included in `$sealed`. `open` still needs the same bytes, or it fails. Use it to bind a message to its context.

`$sealed` is a string of raw bytes: the 24 byte nonce, then the ciphertext, then the 16 byte tag. Echo strings are binary-safe, so a zero byte is a byte like any other. That layout is libsodium's `crypto_aead_xchacha20poly1305_ietf` in combined mode with the nonce in front, so either side can be libsodium.

If you are coming from PHP, here is the catch: `hash('sha256', $s)` hands you hex. Everything in this module that produces bytes produces the bytes. `hex` is a separate call, on purpose. The next thing you do with a digest or a key is almost never print it.

## Installing

From your project directory:

```bash
epm add echolang/libcrypto
```

That writes a `#[requires:]` line and vendors the sources. Echo sees the `crypto` namespace as soon as the module loads. The C (Monocypher plus a tiny shim) rides along from this module's own `#[cc: sources]`. You never write a `#[cc:]` yourself.

Runs on darwin, linux and windows, matching Echo's prebuilts. Randomness is `arc4random_buf` on darwin, the `getrandom` syscall then `/dev/urandom` on linux, and `BCryptGenRandom` on windows. Linux does not link libc's `getrandom`, so libcrypto adds no glibc 2.25 requirement of its own. The module links `bcrypt` on windows itself, so there is nothing to add on your side.

The shim exists for three things Echo should not say to Monocypher directly: Argon2's work area, an opaque BLAKE2b context, and a copy of the Ed25519 seed so Monocypher can wipe its own scratch instead of yours. Monocypher trusts the sizes it is given. The wrappers check first, because I do not.

## Authenticated encryption

`secretKey` is `random(32)`. `seal` encrypts and authenticates. `open` gives you the plaintext, or tells you the bytes were tampered with. Nothing of a forged message is returned.

```echo
string $key = guard secretKey() else {
    die('no randomness');
}

string $sealed = guard seal($key, $message) else {
    die('seal failed');
}

string $plain = guard open($key, $sealed) else ($e) {
    match ($e) {
        .forged => {
            die('tampered');
        },
        .truncated => {
            die('too short to be a sealed message');
        },
        else => {
            die('open failed');
        },
    }
}
```

The nonce is random and 24 bytes long, so a key can seal as many messages as you will ever send without a nonce repeating. Sealing the same plaintext twice produces different bytes. That is the point.

A key that is not 32 bytes is `SealError::keySize` / `OpenError::keySize`. A sealed value shorter than a nonce and a tag is `.truncated`. A bad tag, a wrong key, or the wrong associated data is `.forged`. Those are different questions, and the type keeps them apart.

```echo
crypto::KEY_BYTES     // 32
crypto::NONCE_BYTES   // 24
crypto::TAG_BYTES     // 16
```

`$sealed->size()` is `NONCE_BYTES + $message->size() + TAG_BYTES`.

## Signatures

A `SigningKey` signs. Anyone holding its 32 byte public key can `verify`. RFC 8032 Ed25519, the same bytes libsodium's `crypto_sign` produces.

```echo
use crypto::{SigningKey, verify};

SigningKey $key = guard SigningKey::generate() else {
    die('no randomness');
}

string $sig = $key->sign('hello');

if (!verify($key->publicKey(), 'hello', $sig)) {
    die('no');
}
```

`sign` is deterministic: the same key and message always give the same signature. `verify` is a `bool`. A public key or signature of the wrong size is simply not valid. I prefer that over a `result`, because "31 bytes" is not a special failure. It is just not a signature.

The same goes for a public key no honest signer has. Under a low-order point one fixed signature fits every message, so anyone who gets to register their own key could "sign" anything. `verify` says no to those, and to a key that is not in its canonical encoding. libsodium does too.

The whole secret is the 32 byte seed. Store `$key->seed()`. `restore` rebuilds the key from those 32 bytes, and hands back `null` when the seed is the wrong size:

```echo
SigningKey $key = guard SigningKey::restore($seed) else {
    die('seed is not 32 bytes');
}
```

A bare `SigningKey $key;` does not compile, so there is no key without a secret to handle. `ExchangeKey` and `P256Key` work the same way.

If you have a libsodium 64 byte secret key, the first 32 bytes are this seed.

```echo
crypto::SEED_BYTES        // 32
crypto::PUBLIC_KEY_BYTES  // 32
crypto::SIGNATURE_BYTES   // 64
```

## Verifying ES256 and RS256

Passkeys and hardware keys mostly sign with ES256, Windows Hello with RS256, and so do plenty of JWT issuers. You hold their public key and check what they sent:

```echo
use crypto::{P256Key, RsaKey, verifyEs256, verifyRs256};

P256Key $key = guard P256Key::restore(x: $x, y: $y) else {
    die('not a point on P-256');
}

if (!verifyEs256($key, $signedBytes, $derSignature)) {
    die('not signed by that key');
}
```

`restore` checks the point is on the curve, so a key it hands you is a real one. `P256Key::restore(point:)` takes the 65 byte `04 || x || y` form instead. The signature is DER, `SEQUENCE { r, s }`, the way WebAuthn and X.509 carry it, and only strict DER counts. A JWS carries the raw 64 byte `r || s`, so that has its own overload: `verifyEs256($key, $msg, raw: $sig)`.

Strict DER is about the encoding, not about which of the two valid signatures you got. ECDSA's `(r, s)` and `(r, n - s)` both check out, and both verify here. WebAuthn does not ask for low-S, so neither does this. If your protocol treats signatures as unique, normalize `s` yourself.

RSA is the same shape:

```echo
RsaKey $key = guard RsaKey::restore(modulus: $n, exponent: $e) else ($why) {
    die("not a usable RSA key: {$why}");
}

bool $ok = verifyRs256($key, $signedBytes, $signature);
```

`restore` takes odd 2048 to 8192 bit moduli and odd exponents from 3 to 32 bits, so one verify costs at most 64 modular multiplications, whoever made the key. Anything else is an `RsaKeyError`: `tooSmall` and `tooLarge` carry the modulus size, `evenModulus` and `badExponent` say the rest, and `"{$why}"` reads as a sentence. `verifyRs256` opens the signature and compares the whole block against the one the message must give, in constant time. It never parses padding, so there is no padding parser to get wrong.

The P-256 arithmetic is [micro-ecc](https://github.com/kmackay/micro-ecc) v1.1, vendored unmodified under `c/uecc` and built with every other curve compiled out. The RSA arithmetic is a small pure-Echo bignum. Neither signs, and neither handles a secret.

## Key exchange

Two sides each make an `ExchangeKey`, swap public keys, and `agree` on the same 32 byte secret without it ever crossing the wire. Feed that to `seal` and `open`.

```echo
use crypto::{ExchangeKey, seal, open};

ExchangeKey $alice = guard ExchangeKey::generate() else {
    die('no randomness');
}
ExchangeKey $bob = guard ExchangeKey::generate() else {
    die('no randomness');
}

string $ka = guard $alice->agree($bob->publicKey()) else {
    die('agree failed');
}
string $kb = guard $bob->agree($alice->publicKey()) else {
    die('agree failed');
}

string $sealed = guard seal($ka, 'hi bob') else {
    die('seal failed');
}
string $plain = guard open($kb, $sealed) else {
    die('open failed');
}
```

`$ka` and `$kb` are the same 32 bytes. The secret you store is `$alice->secret()`. `restore` rebuilds the key from it, the same way a signing seed works.

Here is the catch: the session key is not the raw X25519 output. That output is not uniform. `agree` runs BLAKE2b over it and both public keys in a fixed order, so the result is uniform, bound to this pair, and the same no matter which side computes it. That is libsodium's `generichash` over `crypto_scalarmult` and the two public keys, smaller first. Raw `crypto_scalarmult` on the other side will not match.

A public key that is not 32 bytes is `AgreeError::publicKeySize`. A low-order point (the all-zero public key, for example) would make the shared secret all zeros whatever our key is. Nobody honest sends one. That is `.weakKey`.

## Passwords

`hashPassword` gives you one string to store. `verifyPassword` checks a login against it. Argon2id, RFC 9106, the PHC string every Argon2 implementation reads:

```
$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>
```

That is exactly what PHP's `password_hash(PASSWORD_ARGON2ID)` writes. A table filled by PHP verifies here, and the other way round.

```echo
use crypto::{hashPassword, verifyPassword, needsRehash};

string $encoded = guard hashPassword($password) else {
    die('could not hash');
}

bool $ok = guard verifyPassword($password, $encoded) else {
    die('could not check');
}

if (!$ok) {
    die('no');
}

if (needsRehash($encoded)) {
    string $again = guard hashPassword($password) else {
        die('could not hash');
    }
    // store $again
}
```

The default cost is `PasswordCost::standard()`: 64 MiB and 3 passes, RFC 9106's second recommendation on a single lane. Around a tenth of a second on a laptop, which is right for a login. Raise memory first if you want it more expensive. That is what makes GPUs and custom hardware pay.

```echo
use crypto::PasswordCost;

string $encoded = guard hashPassword($password, PasswordCost(131072, 3)) else {
    die('could not hash');
}
```

Lanes are recorded in the hash but computed on one thread here. Bumping `p` does not make this faster. It just makes a hash this process will still compute, slowly, on one core.

`verifyPassword` answers yes or no, or `.outOfMemory` when there was no memory for the work area. Then the password was never checked, so do not tell the user it was wrong, and do not count it towards a lockout.

Anything that is not a well-formed Argon2id string, or that asks for a cost outside the limits, is simply a no. `argon2i` and `argon2d` are not Argon2id. `needsRehash` is true for those too, and for a string that does not parse.

Cost limits, the ones `PasswordError::badCost` names: memory 8 KiB to 4 GiB, passes 1 to 64, lanes 1 to 16, and memory at least 8 KiB per lane. Hashing can also fail because the OS would not hand out a salt, or because there was not enough memory for the work area. And Argon2 takes at most 4294967295 bytes of password: a longer one is `.passwordSize` when you hash it, and a no when you verify it.

## Hashing

BLAKE2b is the hash to reach for unless something outside your program picks SHA-256. Faster in software, and a MAC on its own when given a key.

```echo
use crypto::{blake2b, sha256, hex};

echo hex(blake2b('abc'));
echo hex(sha256('abc'));

string $long = guard blake2b('abc', 64) else {
    die('not a BLAKE2b size');
}
```

`blake2b` is 32 bytes unless you say otherwise. `sha256` is 32. `sha512` is 64, one-shot, from the Monocypher half that Ed25519 needs anyway.

BLAKE2b makes 1 to 64 bytes and takes a key of 1 to 64. So the moment you pick a size or bring a key, you get a `result`: `Blake2bError::digestSize` or `.keySize`, with the size you gave it. Plain `blake2b($data)` has nothing to get wrong and hands back the string. An empty key is an error too, not the plain hash. A MAC anyone can compute is not a MAC.

### Incremental

When the message arrives in pieces, the hasher classes take `update` as often as you like. `finish` hands back the digest and resets, so the same value can hash the next message.

```echo
use crypto::{Blake2b, Sha256};

Sha256 $h = Sha256();
$h->update('hello, ');
$h->update('world');
string $digest = $h->finish();

Blake2b $mac = guard Blake2b::make(key: $key) else {
    die('a BLAKE2b key is 1 to 64 bytes');
}
$mac->update($header);
$mac->update($body);
string $tag = $mac->finish();
```

`Blake2b()` is the plain 32 byte hasher. `Blake2b::make(size: 64)` and `Blake2b::make(key: $key)` are the ones that can say no.

`Blake2b`, `Sha256`, `Sha1`, `Md5`. SHA-512 has no incremental form yet.

### HMAC

Keyed BLAKE2b is a MAC. HMAC is here for the other side that already picked a SHA.

```echo
use crypto::{blake2b, hmacSha256, hmacSha1, hmacSha512, equal};

string $expected = guard blake2b(key: $key, $data) else {
    die('a BLAKE2b key is 1 to 64 bytes');
}

if (!equal($got, $expected)) {
    die('bad mac');
}

hmacSha256($key, $data)   // 32 bytes
hmacSha1($key, $data)     // 20 bytes, TOTP and HOTP
hmacSha512($key, $data)   // 64 bytes
```

A key longer than the hash's block is hashed first, as RFC 2104 says: 64 bytes for SHA-256 and SHA-1, 128 for SHA-512. HMAC is one-shot.

### SHA-1 and MD5

SHA-1 is broken for collisions. MD5 is thoroughly broken for collisions. They are here for checksums, ETags, git object ids, TOTP, and the protocols that insist on them. They are the wrong hash for anything you are inventing today.

```echo
use crypto::{sha1, md5, hex};

echo hex(sha1('abc'));
echo hex(md5('abc'));
```

## Random bytes

`random($n)` is `$n` bytes from the operating system. Good for session ids, tokens, and keys. `secretKey` is this, pinned to 32.

```echo
use crypto::random;

string $token = guard random(16) else {
    die('no randomness');
}
```

`random(0)` is an empty string, successfully. On linux, the `getrandom` syscall may return short or be interrupted by a signal; the wrapper loops until it has filled the buffer. A kernel that has no such call, or a seccomp filter that refuses it, is remembered, and later fills read `/dev/urandom`. On windows, `BCryptGenRandom` takes a 32-bit length, so a request past 4 GiB goes in several calls, and a failing call hands its NTSTATUS back as `$code`.

## Hex

Lowercase, two characters per byte. `unhex` accepts either case and hands back `null` when the length is odd or a character is not a hex digit.

```echo
use crypto::{hex, unhex, sha256};

echo hex(sha256('abc'));
// ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

string $raw = guard unhex('00ff10Ab') else {
    die('bad hex');
}
```

## Comparing secrets

`==` on strings can stop at the first difference. For a MAC, a token, or anything else an attacker gets to time, that is the leak. `equal` walks every byte of `$a` either way.

```echo
use crypto::equal;

if (!equal($got, $expected)) {
    die('no');
}
```

Unequal lengths are unequal, and the length itself is not treated as a secret. `verify` and `verifyPassword` already go through this. Your own HMAC check should too.

## Failures

Three shapes, on purpose.

A call that can fail at runtime returns `result<T, E>`: `random`, `secretKey`, `seal`, `open`, `agree`, `hashPassword`, `verifyPassword`, `SigningKey::generate`, `ExchangeKey::generate`, `RsaKey::restore`, `Blake2b::make`, and `blake2b` with a size or a key. `guard` is the short way through.

A yes-or-no about bytes already in hand is a `bool`: `verify`, `verifyEs256`, `verifyRs256`, `equal`. Wrong size, a flipped bit: no.

Absence of a well-formed value is `null`: `SigningKey::restore`, `ExchangeKey::restore`, `P256Key::restore`, `unhex`. `guard` unwraps those too.

Nothing you pass in makes this library `die`. The one `die` left is running out of memory for the few hundred bytes of a BLAKE2b context. At that point the machine is done.

Only `RsaKeyError` has a `str::from` so far, so `"{$why}"` reads as a sentence there. For the other error enums, match the case you care about.

## Testing

```bash
echoc test
```

RFC vectors for XChaCha20-Poly1305, Ed25519, X25519, BLAKE2b, SHA-256, SHA-512, SHA-1, MD5, HMAC, and RFC 6979 for ES256. Every Wycheproof case for ES256 (DER and raw) and RS256 with 2048-bit keys, embedded from `tests/vectors/` (`gen.py` rebuilds them). PHP-made Argon2id strings. libsodium's session-key construction. Flipping every byte of a sealed message and a signature. No network, no extra packages. The C is the copy under `c/`.

One password test hashes at the standard 64 MiB cost. The rest of that file uses a cheap one, so the suite stays a couple of seconds.

## What is not here yet

These are deliberate postponements, not accidents.

- **AES, signing with RSA or NIST curves, PS256, ES384.** Verifying ES256 and RS256 is here, for the keys other people hold. Making those signatures is not.
- **Four Wycheproof ES256 cases.** micro-ecc v1.1 refuses two valid signatures built to hit a corner of its Shamir ladder (`EdgeCaseShamirMultiplication` and an extreme `k`), in both encodings. An honest signer hits that with odds near 2^-256, and it only ever refuses. The test pins those four tcIds, so any other disagreement still fails.
- **Incremental SHA-512 and incremental HMAC.** One-shot today. `Blake2b`, `Sha256`, `Sha1`, and `Md5` already take `update`.
- **HKDF as a named function.** Keyed BLAKE2b covers "turn this secret into this many bytes."
- **Hashing a file for you.** Feed the hasher. `std::io` already opens files.
- **Locked memory, a guaranteed wipe.** Keys are ordinary Echo strings. Copy-on-write, no `mlock`. The Ed25519 shim copies the seed so Monocypher wipes scratch instead of your string, and that is as far as it goes.
- **TLS.** Plain bytes. Terminate in front, or wait.
- **Error sentences.** `"{$e}"` is not implemented for these enums.

## Where things live

| File | What it holds |
|---|---|
| `src/aead.eco` | `seal`, `open`, `secretKey`, XChaCha20-Poly1305 |
| `src/sign.eco` | `SigningKey`, `verify`, Ed25519 |
| `src/p256.eco` | `P256Key`, `verifyEs256`, the strict DER signature reader |
| `src/rsa.eco` `src/bigint.eco` | `RsaKey`, `verifyRs256`, the bignum behind it |
| `src/kx.eco` | `ExchangeKey`, X25519, the session-key hash |
| `src/password.eco` | Argon2id, PHC parse, `hashPassword` / `verifyPassword` |
| `src/blake2b.eco` | one-shot and incremental BLAKE2b, keyed and not |
| `src/sha256.eco` `sha1.eco` `md5.eco` | the pure-Echo hashes |
| `src/sha512.eco` | SHA-512 and HMAC-SHA512, via Monocypher |
| `src/hmac.eco` | HMAC-SHA256, HMAC-SHA1 |
| `src/random.eco` | `random`, darwin / linux / windows |
| `src/hex.eco` `equal.eco` | hex, `unhex`, constant-time compare |
| `src/monocypher.eco` | the `extern` block, `room` |
| `src/bytes.eco` | rotates, endian reads, used by the Echo hashes |
| `laws/*.eco` | what `echoc prove` checks: base64 and hex digits round-trip, rotates undo, words written big- or little-endian read back, the compare accumulator never drops a difference, hash padding fills one or two blocks, both sides of a key exchange hash the same transcript |
| `c/monocypher.c` `c/monocypher-ed25519.c` | Loup Vaillant's Monocypher |
| `c/shim.c` | Argon2 work area, BLAKE2b heap context, Ed25519 seed copy |
| `c/p256.c` `c/uecc/` | micro-ecc v1.1, P-256 only, and the two calls Echo makes into it |

This module is MIT. Monocypher under `c/` is BSD-2-Clause or CC0 and keeps its own licence file. micro-ecc under `c/uecc` is BSD-2-Clause, with its licence beside it.
