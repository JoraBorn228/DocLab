"""Кузнечик (ГОСТ 34.12—2018) и режим гаммирования (ГОСТ 34.13—2018).

Учебная реализация. Формат файла: KZ21 + 8 байт IV + шифртекст.
Ключ хранится в отдельном файле из 32 байт (шестнадцатеричная запись).
"""
from __future__ import annotations

import argparse
import secrets
from pathlib import Path

PI = (
    252,238,221,17,207,110,49,22,251,196,250,218,35,197,4,77,
    233,119,240,219,147,46,153,186,23,54,241,187,20,205,95,193,
    249,24,101,90,226,92,239,33,129,28,60,66,139,1,142,79,
    5,132,2,174,227,106,143,160,6,11,237,152,127,212,211,31,
    235,52,44,81,234,200,72,171,242,42,104,162,253,58,206,204,
    181,112,14,86,8,12,118,18,191,114,19,71,156,183,93,135,21,
    161,150,41,16,123,154,199,243,145,120,111,157,158,178,177,
    50,117,25,61,255,53,138,126,109,84,198,128,195,189,13,87,
    223,245,36,169,62,168,67,201,215,121,214,246,124,34,185,
    3,224,15,236,222,122,148,176,188,220,232,40,80,78,51,10,
    74,167,151,96,115,30,0,98,68,26,184,56,130,100,159,38,65,
    173,69,70,146,39,94,85,47,140,163,165,125,105,213,149,59,
    7,88,179,64,134,172,29,247,48,55,107,228,136,217,231,137,
    225,27,131,73,76,63,248,254,141,83,170,144,202,216,133,97,
    32,113,103,164,45,43,9,91,203,155,37,208,190,229,108,82,
    89,166,116,210,230,244,180,192,209,102,175,194,57,75,99,182,
)
L_COEFF = (148,32,133,16,194,192,1,251,1,192,194,16,133,32,148,1)
PI_INV = tuple(PI.index(i) for i in range(256))
MAGIC = b'KZ21'
TEST_KEY = bytes.fromhex('8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef')


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def gf_mul(a: int, b: int) -> int:
    out = 0
    for _ in range(8):
        if b & 1:
            out ^= a
        a = ((a << 1) ^ (0xC3 if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return out


def r(state: bytes) -> bytes:
    x = 0
    for byte, coeff in zip(state, L_COEFF, strict=True):
        x ^= gf_mul(byte, coeff)
    return bytes([x]) + state[:15]


def r_inv(state: bytes) -> bytes:
    result = bytearray(state[1:] + b'\x00')
    x = state[0]
    for byte, coeff in zip(result[:15], L_COEFF[:15], strict=True):
        x ^= gf_mul(byte, coeff)
    result[15] = x
    return bytes(result)


def l(state: bytes) -> bytes:
    for _ in range(16):
        state = r(state)
    return state


def l_inv(state: bytes) -> bytes:
    for _ in range(16):
        state = r_inv(state)
    return state


def round_keys(key: bytes) -> list[bytes]:
    if len(key) != 32:
        raise ValueError('Ключ должен содержать 32 байта')
    left, right = key[:16], key[16:]
    keys = [left, right]
    for i in range(1, 33):
        constant = l(i.to_bytes(16, 'big'))
        left, right = xor(l(bytes(PI[v] for v in xor(left, constant))), right), left
        if i % 8 == 0:
            keys.extend([left, right])
    return keys


def encrypt_block(block: bytes, keys: list[bytes]) -> bytes:
    if len(block) != 16:
        raise ValueError('Блок должен содержать 16 байт')
    for key in keys[:9]:
        block = l(bytes(PI[v] for v in xor(block, key)))
    return xor(block, keys[9])


def decrypt_block(block: bytes, keys: list[bytes]) -> bytes:
    if len(block) != 16:
        raise ValueError('Блок должен содержать 16 байт')
    block = xor(block, keys[9])
    for key in reversed(keys[:9]):
        block = xor(bytes(PI_INV[v] for v in l_inv(block)), key)
    return block


def ctr(data: bytes, key: bytes, iv: bytes) -> bytes:
    if len(iv) != 8:
        raise ValueError('IV должен содержать 8 байт')
    keys = round_keys(key)
    out = bytearray()
    for index in range(0, len(data), 16):
        counter = int.from_bytes(iv + b'\x00' * 8, 'big') + index // 16
        if counter >= 1 << 128:
            raise ValueError('Счётчик переполнен')
        gamma = encrypt_block(counter.to_bytes(16, 'big'), keys)
        part = data[index:index + 16]
        out.extend(xor(part, gamma[:len(part)]))
    return bytes(out)


def selftest() -> None:
    keys = round_keys(TEST_KEY)
    plain = bytes.fromhex('1122334455667700ffeeddccbbaa9988')
    expected = bytes.fromhex('7f679d90bebc24305a468d42b9d4edcd')
    assert keys[2].hex() == 'db31485315694343228d6aef8cc78c44'
    assert encrypt_block(plain, keys) == expected
    assert decrypt_block(expected, keys) == plain
    blocks = bytes.fromhex(
        '1122334455667700ffeeddccbbaa9988'
        '00112233445566778899aabbcceeff0a'
        '112233445566778899aabbcceeff0a00'
        '2233445566778899aabbcceeff0a0011'
    )
    expected_ctr = bytes.fromhex(
        'f195d8bec10ed1dbd57b5fa240bda1b8'
        '85eee733f6a13e5df33ce4b33c45dee4'
        'a5eae88be6356ed3d5e877f13564a3a5'
        'cb91fab1f20cbab6d1c6d15820bdba73'
    )
    iv = bytes.fromhex('1234567890abcef0')
    assert ctr(blocks, TEST_KEY, iv) == expected_ctr
    assert ctr(expected_ctr, TEST_KEY, iv) == blocks
    partial = b'1234567'
    assert ctr(partial, TEST_KEY, iv) != partial
    assert ctr(ctr(partial, TEST_KEY, iv), TEST_KEY, iv) == partial
    print('ГОСТ 34.12—2018, А.2.4–А.2.6: ключ, блок, обратное преобразование — ОК')
    print('ГОСТ 34.13—2018, А.2.3: четыре блока CTR и обратное преобразование — ОК')


def main() -> None:
    ap = argparse.ArgumentParser(description='Учебное шифрование файлов: Кузнечик / CTR')
    sub = ap.add_subparsers(dest='command', required=True)
    sub.add_parser('selftest')
    g = sub.add_parser('genkey');g.add_argument('keyfile', type=Path)
    for name in ('encrypt','decrypt'):
        parser = sub.add_parser(name)
        parser.add_argument('source', type=Path)
        parser.add_argument('target', type=Path)
        parser.add_argument('keyfile', type=Path)
    args = ap.parse_args()
    if args.command == 'selftest':
        selftest();return
    if args.command == 'genkey':
        if args.keyfile.exists():
            raise FileExistsError('Ключ уже существует; повторная генерация уничтожит доступ к шифртексту')
        args.keyfile.write_text(secrets.token_hex(32) + '\n', encoding='ascii')
        print('Ключ создан:', args.keyfile);return
    key = bytes.fromhex(args.keyfile.read_text(encoding='ascii').strip())
    if args.command == 'encrypt':
        if args.target.exists():
            raise FileExistsError(args.target)
        iv = secrets.token_bytes(8)
        args.target.write_bytes(MAGIC + iv + ctr(args.source.read_bytes(), key, iv))
        print('Зашифровано; IV:', iv.hex(), 'байт:', args.target.stat().st_size)
    else:
        if args.target.exists():
            raise FileExistsError(args.target)
        blob = args.source.read_bytes()
        if len(blob) < 12 or blob[:4] != MAGIC:
            raise ValueError('Неверный заголовок шифртекста')
        args.target.write_bytes(ctr(blob[12:], key, blob[4:12]))
        print('Расшифровано; байт:', args.target.stat().st_size)


if __name__ == '__main__':
    main()
