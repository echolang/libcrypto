"""
Turns Wycheproof JSON (https://github.com/C2SP/wycheproof, testvectors_v1/) into the line files the
tests embed. Run from anywhere: python3 gen.py <dir with the json files>.

A key line starts a group, every line after it is one test: `<tcId> <v|i> <msg hex> <sig hex>`,
with `-` for an empty field. `acceptable` cases are written as `a` and only checked not to crash.
"""
import json, os, sys

here = os.path.dirname(os.path.abspath(__file__))
src = sys.argv[1]

def write(name, out, key):
    d = json.load(open(os.path.join(src, name)))
    lines = [f"# {name} ({d.get('generatorVersion', '')}), {d['numberOfTests']} tests"]
    for g in d['testGroups']:
        lines.append(key(g))
        for t in g['tests']:
            r = {'valid': 'v', 'invalid': 'i', 'acceptable': 'a'}[t['result']]
            lines.append(f"{t['tcId']} {r} {t['msg'] or '-'} {t['sig'] or '-'}")
    open(os.path.join(here, out), 'w').write('\n'.join(lines) + '\n')

write('ecdsa_secp256r1_sha256_test.json', 'es256_der.txt', lambda g: 'k ' + g['publicKey']['uncompressed'])
write('ecdsa_secp256r1_sha256_p1363_test.json', 'es256_raw.txt', lambda g: 'k ' + g['publicKey']['uncompressed'])
write('rsa_signature_2048_sha256_test.json', 'rs256.txt', lambda g: f"k {g['publicKey']['modulus']} {g['publicKey']['publicExponent']}")
