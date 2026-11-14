#!/usr/bin/env python3
"""
pico_homekit のコアを PC 上で検証するテスト。

C 側 (test/host_main.c をビルドしたもの) に対して、このスクリプトが
HomeKit コントローラ (iPhone 役) として振る舞う。暗号処理は C 側とは
独立に純 Python で書いてあるので、両者が一致すれば実装の正しさの裏付けになる。

    python test/hap_test.py <ハーネスの実行ファイル>
"""
import hashlib
import hmac
import json
import os
import struct
import subprocess
import sys
import tempfile

# ------------------------------------------------------------------ 参照実装

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P


def sha512(*parts):
    return hashlib.sha512(b"".join(parts)).digest()


def hkdf(ikm, salt, info):
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:32]


# --- ChaCha20-Poly1305 (RFC 8439)
def _rotl(v, n):
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 7)


def chacha_block(key, counter, nonce):
    init = list(struct.unpack("<16I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce))
    s = init[:]
    for _ in range(10):
        _qr(s, 0, 4, 8, 12); _qr(s, 1, 5, 9, 13); _qr(s, 2, 6, 10, 14); _qr(s, 3, 7, 11, 15)
        _qr(s, 0, 5, 10, 15); _qr(s, 1, 6, 11, 12); _qr(s, 2, 7, 8, 13); _qr(s, 3, 4, 9, 14)
    return struct.pack("<16I", *[(a + b) & 0xFFFFFFFF for a, b in zip(s, init)])


def chacha_xor(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha_block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)


def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r % (2**130 - 5)
    return ((acc + s) % 2**128).to_bytes(16, "little")


def _pad16(b):
    return b"\x00" * (-len(b) % 16)


def aead_encrypt(key, nonce, pt, aad=b""):
    ct = chacha_xor(key, 1, nonce, pt)
    mac = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct + poly1305(chacha_block(key, 0, nonce)[:32], mac)


def aead_decrypt(key, nonce, data, aad=b""):
    ct, tag = data[:-16], data[-16:]
    mac = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    if not hmac.compare_digest(tag, poly1305(chacha_block(key, 0, nonce)[:32], mac)):
        raise ValueError("AEAD tag mismatch")
    return chacha_xor(key, 1, nonce, ct)


# --- X25519 (RFC 7748)
def x25519(k, u):
    k = bytearray(k); k[0] &= 248; k[31] &= 127; k[31] |= 64
    k = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") & (2**255 - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        if swap ^ kt:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A = (x2 + z2) % P; AA = A * A % P; B = (x2 - z2) % P; BB = B * B % P
        E = (AA - BB) % P; C = (x3 + z3) % P; Dd = (x3 - z3) % P
        DA = Dd * A % P; CB = C * B % P
        x3 = (DA + CB) ** 2 % P; z3 = x1 * (DA - CB) ** 2 % P
        x2 = AA * BB % P; z2 = E * (AA + 121665 * E) % P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


# --- Ed25519 (RFC 8032 の参照実装に沿ったもの)
def _pt_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P; b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P; d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _pt_mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _pt_add(q, p)
        p = _pt_add(p, p)
        s >>= 1
    return q


def _recover_x(y, sign):
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_GY = 4 * pow(5, P - 2, P) % P
_G = (_recover_x(_GY, 0), _GY, 1, _recover_x(_GY, 0) * _GY % P)


def _compress(p):
    zi = pow(p[2], P - 2, P)
    x, y = p[0] * zi % P, p[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decompress(s):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % P)


def _expand(seed):
    h = sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed_pubkey(seed):
    return _compress(_pt_mul(_expand(seed)[0], _G))


def ed_sign(seed, msg):
    a, prefix = _expand(seed)
    A = _compress(_pt_mul(a, _G))
    r = int.from_bytes(sha512(prefix, msg), "little") % L
    R = _compress(_pt_mul(r, _G))
    h = int.from_bytes(sha512(R, A, msg), "little") % L
    return R + ((r + h * a) % L).to_bytes(32, "little")


def ed_verify(pk, msg, sig):
    A = _decompress(pk); R = _decompress(sig[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(sha512(sig[:32], pk, msg), "little") % L
    lhs = _pt_mul(s, _G); rhs = _pt_add(R, _pt_mul(h, A))
    return (lhs[0] * rhs[2] - rhs[0] * lhs[2]) % P == 0 and (lhs[1] * rhs[2] - rhs[1] * lhs[2]) % P == 0


# --- SRP (3072bit / SHA-512)
N_HEX = """
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD
EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F
83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B
E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510
15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7
ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C
BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF
"""
N = int("".join(N_HEX.split()), 16)
G = 5


def pad(x):
    return x.to_bytes(384, "big")


def b2i(b):
    return int.from_bytes(b, "big")


# ------------------------------------------------------------------ TLV8

T_METHOD, T_ID, T_SALT, T_PK, T_PROOF, T_ENC, T_STATE, T_ERROR, T_SIG, T_PERMS, T_SEP = 0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 255


def tlv(*items):
    out = b""
    for t, v in items:
        if isinstance(v, int):
            v = bytes([v])
        while True:
            out += bytes([t, min(len(v), 255)]) + v[:255]
            v = v[255:]
            if not v:
                break
    return out


def untlv_list(data):
    """(type, value) の並びを返す。分割された値は連結する"""
    res, i, prev_full = [], 0, False
    while i < len(data):
        t, n = data[i], data[i + 1]
        v = data[i + 2:i + 2 + n]
        if res and res[-1][0] == t and prev_full:
            res[-1] = (t, res[-1][1] + v)
        else:
            res.append((t, v))
        prev_full = n == 255
        i += 2 + n
    return res


def untlv(data):
    return dict(untlv_list(data))


# ------------------------------------------------------------------ ハーネスとの通信

class Harness:
    def __init__(self, exe, store):
        self.p = subprocess.Popen([exe, store], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.closed = False

    def _xfer(self, hdr, data=b""):
        self.p.stdin.write(hdr + data)
        self.p.stdin.flush()
        h = self.p.stdout.read(5)
        assert len(h) == 5, "harness died"
        self.closed = bool(h[0])
        return self.p.stdout.read(struct.unpack("<I", h[1:])[0])

    def send(self, data):
        return self._xfer(struct.pack("<I", len(data)), data)

    def reconnect(self):
        self._xfer(b"\xff\xff\xff\xff")

    def txt(self):
        return dict(l.split("=", 1) for l in self._xfer(b"\xfe\xff\xff\xff").decode().split())

    def stop(self):
        self.p.stdin.close()
        self.p.wait(timeout=5)


def parse_http(data):
    """応答を (ステータス行, ヘッダ dict, ボディ, 残り) に分ける"""
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    hdrs = {k.lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:])}
    n = int(hdrs.get("content-length", 0))
    return lines[0], hdrs, rest[:n], rest[n:]


def http_req(method, path, body=b"", ctype=None):
    h = f"{method} {path} HTTP/1.1\r\nHost: Test._hap._tcp.local\r\n"
    if body or method != "GET":
        h += f"Content-Length: {len(body)}\r\n"
    if ctype:
        h += f"Content-Type: {ctype}\r\n"
    return h.encode() + b"\r\n" + body


class Session:
    """Pair Verify 後の暗号化セッション"""

    def __init__(self, hn, shared):
        self.hn = hn
        self.wkey = hkdf(shared, b"Control-Salt", b"Control-Write-Encryption-Key")
        self.rkey = hkdf(shared, b"Control-Salt", b"Control-Read-Encryption-Key")
        self.wcnt = self.rcnt = 0

    def seal(self, data):
        out = b""
        for i in range(0, len(data), 1024):
            chunk = data[i:i + 1024]
            aad = struct.pack("<H", len(chunk))
            out += aad + aead_encrypt(self.wkey, b"\0" * 4 + struct.pack("<Q", self.wcnt), chunk, aad)
            self.wcnt += 1
        return out

    def open(self, data):
        out = b""
        while data:
            n = struct.unpack("<H", data[:2])[0]
            assert n <= 1024
            out += aead_decrypt(self.rkey, b"\0" * 4 + struct.pack("<Q", self.rcnt), data[2:2 + n + 16], data[:2])
            self.rcnt += 1
            data = data[2 + n + 16:]
        return out

    def raw(self, plain):
        return self.open(self.hn.send(self.seal(plain)))

    def req(self, method, path, body=b"", ctype=None):
        status, hdrs, body, rest = parse_http(self.raw(http_req(method, path, body, ctype)))
        return status, body, rest

    def json(self, method, path, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        status, body, rest = self.req(method, path, body, "application/hap+json" if obj is not None else None)
        return status, (json.loads(body) if body else None), rest


def pairing_post(hn, path, body):
    status, hdrs, body, _ = parse_http(hn.send(http_req("POST", path, body, "application/pairing+tlv8")))
    assert status == "HTTP/1.1 200 OK", status
    assert hdrs["content-type"] == "application/pairing+tlv8"
    return untlv(body)


# ------------------------------------------------------------------ テスト本体

checks = 0


def check(cond, what):
    global checks
    checks += 1
    if not cond:
        raise AssertionError(what)
    print(f"  ok  {what}")


def test_primitives(exe):
    print("[1] 暗号プリミティブ (C 実装 vs Python 参照実装 / RFC のテストベクタ)")
    out = dict(l.split("=", 1) for l in subprocess.check_output([exe, "selftest"]).decode().split())
    big = bytes((i * 7 + 1) & 0xFF for i in range(300))

    check(out["sha512_abc"] == hashlib.sha512(b"abc").hexdigest(), "SHA-512 (短い入力)")
    check(out["sha512_300"] == hashlib.sha512(big).hexdigest(), "SHA-512 (複数ブロック)")
    check(out["hkdf"] == hkdf(big[:64], b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info").hex(), "HKDF-SHA512")

    seed1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    check(out["ed_pk1"] == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "Ed25519 公開鍵 (RFC 8032 TEST 1)")
    check(out["ed_sig1"] == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", "Ed25519 署名 (RFC 8032 TEST 1)")
    check(out["ed_pk1"] == ed_pubkey(seed1).hex(), "Ed25519 公開鍵 (Python 実装と一致)")
    check(out["ed_verify1"] == "0" and out["ed_verify1_bad"] == "-1", "Ed25519 検証 (正しい署名 / 壊した署名)")
    seed2 = bytes(i + 3 for i in range(32))
    check(out["ed_pk2"] == ed_pubkey(seed2).hex(), "Ed25519 公開鍵 2")
    check(out["ed_sig2"] == ed_sign(seed2, big).hex(), "Ed25519 署名 2 (300 バイト)")
    check(out["ed_verify2"] == "0" and out["ed_verify2_badmsg"] == "-1", "Ed25519 検証 2")

    check(out["x25519"] == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", "X25519 (RFC 7748)")
    check(out["x25519_base"] == x25519(bytes(200 - i for i in range(32)), b"\x09" + b"\0" * 31).hex(), "X25519 基点")

    key = bytes(0x80 + i for i in range(32))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    # RFC 8439 2.8.2 のベクタで Python 側の実装自体を確認しておく
    sunscreen = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
                 b"sunscreen would be it.")
    check(aead_encrypt(key, nonce, sunscreen, aad)[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691", "Python 参照 AEAD が RFC 8439 と一致")
    ref = aead_encrypt(key, nonce, big, aad)
    check(out["aead_ct"] == ref[:-16].hex() and out["aead_tag"] == ref[-16:].hex(), "ChaCha20-Poly1305 暗号化")
    check(out["aead_dec"] == "0" and out["aead_roundtrip"] == "1" and out["aead_dec_bad"] == "-1", "ChaCha20-Poly1305 復号と改ざん検出")


class Controller:
    def __init__(self):
        self.seed = os.urandom(32)
        self.ltpk = ed_pubkey(self.seed)
        self.id = b"A1B2C3D4-0000-4000-8000-0123456789AB"
        self.acc_id = None
        self.acc_ltpk = None

    def pair_setup(self, hn, code, expect_fail=False):
        r = pairing_post(hn, "/pair-setup", tlv((T_STATE, 1), (T_METHOD, 0)))
        if T_ERROR in r:
            return r[T_ERROR][0]
        assert r[T_STATE] == b"\x02" and len(r[T_PK]) == 384 and len(r[T_SALT]) == 16
        salt, B = r[T_SALT], b2i(r[T_PK])

        a = b2i(os.urandom(32))
        A = pow(G, a, N)
        k = b2i(sha512(pad(N), pad(G)))
        x = b2i(sha512(salt, sha512(b"Pair-Setup:" + code)))
        u = b2i(sha512(pad(A), pad(B)))
        S = pow((B - k * pow(G, x, N)) % N, a + u * x, N)
        K = sha512(pad(S))
        hn_hg = bytes(p ^ q for p, q in zip(sha512(pad(N)), sha512(b"\x05")))
        M1 = sha512(hn_hg, sha512(b"Pair-Setup"), salt, pad(A), pad(B), K)

        r = pairing_post(hn, "/pair-setup", tlv((T_STATE, 3), (T_PK, pad(A)), (T_PROOF, M1)))
        if T_ERROR in r:
            return r[T_ERROR][0]
        assert r[T_STATE] == b"\x04"
        assert r[T_PROOF] == sha512(pad(A), M1, K), "accessory proof M2"

        key = hkdf(K, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
        ix = hkdf(K, b"Pair-Setup-Controller-Sign-Salt", b"Pair-Setup-Controller-Sign-Info")
        sig = ed_sign(self.seed, ix + self.id + self.ltpk)
        sub = tlv((T_ID, self.id), (T_PK, self.ltpk), (T_SIG, sig))
        r = pairing_post(hn, "/pair-setup", tlv((T_STATE, 5), (T_ENC, aead_encrypt(key, b"\0\0\0\0PS-Msg05", sub))))
        if T_ERROR in r:
            return r[T_ERROR][0]
        assert r[T_STATE] == b"\x06"
        sub = untlv(aead_decrypt(key, b"\0\0\0\0PS-Msg06", r[T_ENC]))
        ax = hkdf(K, b"Pair-Setup-Accessory-Sign-Salt", b"Pair-Setup-Accessory-Sign-Info")
        assert ed_verify(sub[T_PK], ax + sub[T_ID] + sub[T_PK], sub[T_SIG]), "accessory signature (M6)"
        self.acc_id, self.acc_ltpk = sub[T_ID], sub[T_PK]
        return 0

    def pair_verify(self, hn, seed=None, cid=None):
        sk = os.urandom(32)
        pk = x25519(sk, b"\x09" + b"\0" * 31)
        r = pairing_post(hn, "/pair-verify", tlv((T_STATE, 1), (T_PK, pk)))
        assert r[T_STATE] == b"\x02"
        apk = r[T_PK]
        shared = x25519(sk, apk)
        key = hkdf(shared, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
        sub = untlv(aead_decrypt(key, b"\0\0\0\0PV-Msg02", r[T_ENC]))
        assert sub[T_ID] == self.acc_id
        assert ed_verify(self.acc_ltpk, apk + sub[T_ID] + pk, sub[T_SIG]), "accessory signature (verify M2)"

        cid = cid or self.id
        sig = ed_sign(seed or self.seed, pk + cid + apk)
        enc = aead_encrypt(key, b"\0\0\0\0PV-Msg03", tlv((T_ID, cid), (T_SIG, sig)))
        r = pairing_post(hn, "/pair-verify", tlv((T_STATE, 3), (T_ENC, enc)))
        if T_ERROR in r:
            return None
        assert r[T_STATE] == b"\x04"
        return Session(hn, shared)


def test_protocol(exe):
    store = os.path.join(tempfile.mkdtemp(prefix="hap_test_"), "store.bin")
    hn = Harness(exe, store)
    ctl = Controller()

    print("[2] 未ペアリング状態")
    txt = hn.txt()
    check(txt["sf"] == "1" and txt["ci"] == "5" and txt["pv"] == "1.1" and len(txt["id"]) == 17, f"mDNS TXT: {txt}")
    status, _, body, _ = parse_http(hn.send(http_req("GET", "/accessories")))
    check(status.startswith("HTTP/1.1 470"), "未認証の /accessories は 470")
    status, _, _, _ = parse_http(hn.send(http_req("POST", "/identify")))
    check(status.startswith("HTTP/1.1 204") and hn.txt()["identified"] == "1", "未ペアリング時の /identify")

    print("[3] Pair Setup")
    check(ctl.pair_setup(hn, b"111-22-333") == 2, "間違ったセットアップコードは認証エラー")
    check(ctl.pair_setup(hn, b"482-91-573") == 0, "正しいコードでペアリング成功 (SRP 証明と Ed25519 署名を相互検証)")
    txt = hn.txt()
    check(txt["sf"] == "0" and int(txt["mdns_updates"]) >= 1, "ペアリング後は sf=0 を再広告")
    check(ctl.pair_setup(hn, b"482-91-573") == 6, "ペアリング済みなら Pair Setup は拒否 (Unavailable)")
    status, _, _, _ = parse_http(hn.send(http_req("POST", "/identify")))
    check(status.startswith("HTTP/1.1 400"), "ペアリング済みの /identify は 400")

    print("[4] Pair Verify と暗号化セッション")
    hn.reconnect()
    check(ctl.pair_verify(hn, seed=os.urandom(32)) is None, "別の鍵での Pair Verify は拒否")
    hn.reconnect()
    s = ctl.pair_verify(hn)
    check(s is not None, "Pair Verify 成功")

    status, acc, _ = s.json("GET", "/accessories")
    check(status == "HTTP/1.1 200 OK", "GET /accessories")
    svcs = acc["accessories"][0]["services"]
    check(acc["accessories"][0]["aid"] == 1 and [x["type"] for x in svcs] == ["3E", "A2", "43", "8A"], "サービス構成")
    check(svcs[0]["iid"] == 1, "アクセサリ情報サービスの iid は 1")
    iids = [x["iid"] for x in svcs] + [c["iid"] for x in svcs for c in x["characteristics"]]
    check(len(set(iids)) == len(iids), "iid が重複していない")
    chars = {c["type"]: c for x in svcs[2:] for c in x["characteristics"]}
    info = {c["type"]: c for c in svcs[0]["characteristics"]}
    check(info["23"]["value"] == "Test Light" and info["14"]["perms"] == ["pw"] and "value" not in info["14"], "アクセサリ情報")
    check(chars["25"] == {"iid": chars["25"]["iid"], "type": "25", "perms": ["pr", "pw", "ev"], "format": "bool", "value": False}, "On の定義")
    check(chars["8"]["minValue"] == 0 and chars["8"]["maxValue"] == 100 and chars["8"]["unit"] == "percentage" and chars["8"]["value"] == 100, "Brightness の定義")
    check(chars["23"]["value"] == 'Test "Lamp"', "文字列のエスケープ")
    check(chars["11"]["value"] == 20.5 and chars["11"]["perms"] == ["pr", "ev"], "温度の定義")
    on, br, temp = chars["25"]["iid"], chars["8"]["iid"], chars["11"]["iid"]

    print("[5] 読み書き")
    status, _, _ = s.json("PUT", "/characteristics", {"characteristics": [{"aid": 1, "iid": on, "value": True}]})
    check(status == "HTTP/1.1 204 No Content", "On = true を書き込み")
    status, r, _ = s.json("GET", f"/characteristics?id=1.{on},1.{br}")
    check(status == "HTTP/1.1 200 OK" and r == {"characteristics": [{"aid": 1, "iid": on, "value": True}, {"aid": 1, "iid": br, "value": 100}]}, "読み出し")
    status, r, _ = s.json("PUT", "/characteristics", {"characteristics": [{"aid": 1, "iid": on, "value": 0}, {"aid": 1, "iid": br, "value": 500}, {"aid": 1, "iid": temp, "value": 1}, {"aid": 1, "iid": 999, "value": 1}]})
    check(status == "HTTP/1.1 207 Multi-Status" and [c["status"] for c in r["characteristics"]] == [0, -70410, -70404, -70409], "範囲外・読み取り専用・存在しない iid への書き込み")
    status, r, _ = s.json("GET", f"/characteristics?id=1.{on},1.2,1.999&meta=1&perms=1&type=1&ev=1")
    c0 = r["characteristics"]
    check(status == "HTTP/1.1 207 Multi-Status" and c0[0]["value"] is False and c0[0]["status"] == 0 and c0[0]["format"] == "bool"
          and c0[0]["type"] == "25" and c0[0]["ev"] is False and c0[1]["status"] == -70405 and c0[2]["status"] == -70409, "meta 付き読み出しとエラー混在")
    status, _, _ = s.json("GET", "/nothing")
    check(status.startswith("HTTP/1.1 404"), "未知のパスは 404")

    print("[6] イベント通知")
    status, r, _ = s.json("PUT", "/characteristics", {"characteristics": [{"aid": 1, "iid": temp, "ev": True}, {"aid": 1, "iid": br, "ev": True}, {"aid": 1, "iid": 2, "ev": True}]})
    check(status == "HTTP/1.1 207 Multi-Status" and [c["status"] for c in r["characteristics"]] == [0, 0, -70406], "購読の登録")
    plain = s.raw(http_req("PUT", "/characteristics", json.dumps({"characteristics": [{"aid": 1, "iid": br, "value": 42}]}).encode()))
    st1, _, _, rest = parse_http(plain)
    st2, hdrs, body, rest2 = parse_http(rest)
    check(st1 == "HTTP/1.1 204 No Content" and st2 == "EVENT/1.0 200 OK" and rest2 == b"", "書き込み応答のあとに EVENT が届く")
    check(json.loads(body) == {"characteristics": [{"aid": 1, "iid": temp, "value": 23.5}]}, "通知内容 (書き込んだ本人には Brightness を通知しない)")

    print("[7] 分割・連結されたリクエスト")
    two = http_req("GET", f"/characteristics?id=1.{br}") + http_req("GET", f"/characteristics?id=1.{temp}")
    plain = s.raw(two)
    _, _, b1, rest = parse_http(plain)
    _, _, b2, _ = parse_http(rest)
    check(json.loads(b1)["characteristics"][0]["value"] == 42 and json.loads(b2)["characteristics"][0]["value"] == 23.5, "1 フレームに 2 リクエスト")
    sealed = s.seal(http_req("GET", "/accessories"))
    check(hn.send(sealed[:7]) == b"", "フレームの途中まででは応答しない")
    status, _, body, _ = parse_http(s.open(hn.send(sealed[7:])))
    again = json.loads(body)["accessories"][0]["services"]
    check(status == "HTTP/1.1 200 OK" and [x["type"] for x in again] == ["3E", "A2", "43", "8A"], "残りが届いたら応答する")
    half = http_req("PUT", "/characteristics", json.dumps({"characteristics": [{"aid": 1, "iid": br, "value": 7}]}).encode())
    check(s.open(hn.send(s.seal(half[:40]))) == b"", "リクエストが 2 フレームに分かれている場合 (前半)")
    status, _, _, _ = parse_http(s.open(hn.send(s.seal(half[40:]))))
    check(status == "HTTP/1.1 204 No Content", "リクエストが 2 フレームに分かれている場合 (後半)")

    print("[8] ペアリング管理と永続化")
    def pairings(*items):
        st, body, _ = s.req("POST", "/pairings", tlv((T_STATE, 1), *items), "application/pairing+tlv8")
        assert st == "HTTP/1.1 200 OK", st
        return untlv_list(body)
    lst = pairings((T_METHOD, 5))
    check(lst == [(T_STATE, b"\x02"), (T_ID, ctl.id), (T_PK, ctl.ltpk), (T_PERMS, b"\x01")], "ペアリング一覧")
    guest_seed = os.urandom(32)
    guest_id = b"GUEST000-0000-4000-8000-000000000001"
    check(pairings((T_METHOD, 3), (T_ID, guest_id), (T_PK, ed_pubkey(guest_seed)), (T_PERMS, 0)) == [(T_STATE, b"\x02")], "ペアリング追加")
    lst = pairings((T_METHOD, 5))
    check(len(lst) == 8 and lst[4][0] == T_SEP and lst[5] == (T_ID, guest_id), "追加後の一覧")

    hn.stop()
    hn = Harness(exe, store)
    s = ctl.pair_verify(hn)
    check(s is not None, "再起動後も Pair Verify できる (ペアリングが保存されている)")
    check(hn.txt()["c#"] == txt["c#"] and hn.txt()["id"] == txt["id"], "再起動後も ID と構成番号が同じ")
    hn.reconnect()
    g = ctl.pair_verify(hn, seed=guest_seed, cid=guest_id)
    check(g is not None, "追加したコントローラで Pair Verify")
    st, body, _ = g.req("POST", "/pairings", tlv((T_STATE, 1), (T_METHOD, 5)), "application/pairing+tlv8")
    check(untlv(body).get(T_ERROR) == b"\x02", "管理者でないコントローラは /pairings を使えない")

    hn.reconnect()
    s = ctl.pair_verify(hn)
    check(pairings((T_METHOD, 4), (T_ID, ctl.id)) == [(T_STATE, b"\x02")], "管理者のペアリングを削除")
    check(hn.closed, "削除されたコントローラの接続は切られる")
    txt2 = hn.txt()
    check(txt2["sf"] == "1", "最後の管理者が消えたら未ペアリング (sf=1) に戻る")
    hn.reconnect()
    check(ctl.pair_setup(hn, b"482-91-573") == 0, "もう一度 Pair Setup できる")

    print("[9] 不正な入力")
    hn.reconnect()
    s = ctl.pair_verify(hn)
    bad = bytearray(s.seal(http_req("GET", "/accessories")))
    bad[10] ^= 1
    check(hn.send(bytes(bad)) == b"" and hn.closed, "改ざんされたフレームは破棄して切断")
    hn.reconnect()
    st, _, _, _ = parse_http(hn.send(http_req("PUT", "/characteristics", b'{"characteristics":[{"aid":1,"iid":10,"value":true}]}')))
    check(st.startswith("HTTP/1.1 470"), "平文での書き込みは拒否")
    s = ctl.pair_verify(hn)
    st, r, _ = s.json("PUT", "/characteristics", {"characteristics": "oops"})
    check(st.startswith("HTTP/1.1 400"), "壊れた JSON は 400")
    hn.send(b"X" * 3000)
    check(hn.closed, "ヘッダが終わらない巨大リクエストは切断")
    hn.stop()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    test_primitives(sys.argv[1])
    test_protocol(sys.argv[1])
    print(f"\nすべて成功 ({checks} 項目)")
