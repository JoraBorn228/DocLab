"""MGM с шифром «Кузнечик» (ГОСТ 34.13—2018, изменение № 1, 5.8).

Учебный формат: MGM3 | IV (16 Б) | длина AAD (4 Б) | длина C (8 Б) |
                 AAD | шифртекст C | имитовставка (16 Б).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import secrets
from pathlib import Path

from kuznechik_ctr import TEST_KEY, encrypt_block, round_keys, xor

BLOCK = 16
HALF = 8
MASK64 = (1 << 64) - 1
MASK128 = (1 << 128) - 1
MAGIC = b'MGM3'


def gf_multiply(a: bytes, b: bytes) -> bytes:
    """Умножение в GF(2^128) по x^128+x^7+x^2+x+1."""
    x, y = int.from_bytes(a, 'big'), int.from_bytes(b, 'big')
    z = 0
    while y:
        if y & 1:
            z ^= x
        y >>= 1
        x <<= 1
        if x & (1 << 128):
            x = (x & MASK128) ^ 0x87
    return z.to_bytes(BLOCK, 'big')


def increment_right(block: bytes) -> bytes:
    left = block[:HALF]
    right = (int.from_bytes(block[HALF:], 'big') + 1) & MASK64
    return left + right.to_bytes(HALF, 'big')


def increment_left(block: bytes) -> bytes:
    left = (int.from_bytes(block[:HALF], 'big') + 1) & MASK64
    return left.to_bytes(HALF, 'big') + block[HALF:]


def padded_blocks(data: bytes):
    for i in range(0, len(data), BLOCK):
        part = data[i:i + BLOCK]
        yield part + bytes(BLOCK - len(part))


def gamma_xor(data: bytes, keys: list[bytes], iv: bytes) -> bytes:
    y = encrypt_block(iv, keys)
    out = bytearray()
    for i in range(0, len(data), BLOCK):
        part = data[i:i + BLOCK]
        gamma = encrypt_block(y, keys)
        out.extend(xor(part, gamma[:len(part)]))
        y = increment_right(y)
    return bytes(out)


def tag_for(aad: bytes, cipher: bytes, keys: list[bytes], iv: bytes) -> bytes:
    z = encrypt_block(bytes([iv[0] | 0x80]) + iv[1:], keys)
    acc = bytes(BLOCK)
    for block in (*padded_blocks(aad), *padded_blocks(cipher)):
        h = encrypt_block(z, keys)
        acc = xor(acc, gf_multiply(h, block))
        z = increment_left(z)
    h = encrypt_block(z, keys)
    lengths = (len(aad) * 8).to_bytes(8, 'big') + (len(cipher) * 8).to_bytes(8, 'big')
    return encrypt_block(xor(acc, gf_multiply(h, lengths)), keys)


def validate(aad: bytes, plain_len: int, iv: bytes) -> None:
    if len(iv) != BLOCK or iv[0] & 0x80:
        raise ValueError('IV должен содержать 127 бит с нулевым старшим битом')
    if len(aad) + plain_len == 0:
        raise ValueError('AAD и документ не могут быть одновременно пустыми')
    if (len(aad) + plain_len) * 8 >= 1 << 64:
        raise ValueError('Превышен предел длины сообщения MGM')


def encrypt(plain: bytes, aad: bytes, key: bytes, iv: bytes) -> tuple[bytes, bytes]:
    validate(aad, len(plain), iv)
    keys = round_keys(key)
    cipher = gamma_xor(plain, keys, iv)
    return cipher, tag_for(aad, cipher, keys, iv)


def decrypt(cipher: bytes, aad: bytes, tag: bytes, key: bytes, iv: bytes) -> bytes:
    validate(aad, len(cipher), iv)
    if len(tag) != BLOCK:
        raise ValueError('Имитовставка должна содержать 16 байт')
    keys = round_keys(key)
    expected = tag_for(aad, cipher, keys, iv)
    if not hmac.compare_digest(expected, tag):
        raise ValueError('Ошибка проверки имитовставки: AAD или шифртекст изменены')
    return gamma_xor(cipher, keys, iv)


def pack(iv: bytes, aad: bytes, cipher: bytes, tag: bytes) -> bytes:
    return MAGIC + iv + len(aad).to_bytes(4, 'big') + len(cipher).to_bytes(8, 'big') + aad + cipher + tag


def unpack(blob: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    if len(blob) < 44 or blob[:4] != MAGIC:
        raise ValueError('Неверный формат MGM3')
    iv = blob[4:20]
    alen = int.from_bytes(blob[20:24], 'big')
    clen = int.from_bytes(blob[24:32], 'big')
    if len(blob) != 32 + alen + clen + 16:
        raise ValueError('Неверная длина файла MGM3')
    aad = blob[32:32 + alen]
    cipher = blob[32 + alen:32 + alen + clen]
    tag = blob[-16:]
    return iv, aad, cipher, tag


def selftest() -> None:
    iv = bytes.fromhex('1122334455667700ffeeddccbbaa9988')
    plain = bytes.fromhex(
        '1122334455667700ffeeddccbbaa9988'
        '00112233445566778899aabbcceeff0a'
        '112233445566778899aabbcceeff0a00'
        '2233445566778899aabbcceeff0a0011'
        'aabbcc'
    )
    aad = bytes.fromhex(
        '02020202020202020101010101010101'
        '04040404040404040303030303030303'
        'ea0505050505050505'
    )
    expected_cipher = bytes.fromhex(
        'a9757b8147956e9055b8a33de89f42fc'
        '8075d2212bf9fd5bd3f7069aadc16b39'
        '497ab15915a6ba85936b5d0ea9f6851c'
        'c60c14d4d3f883d0ab94420695c76deb'
        '2c7552'
    )
    expected_tag = bytes.fromhex('cf5d656f40c34f5c46e8bb0e29fcdb4c')
    keys = round_keys(TEST_KEY)
    assert encrypt_block(iv, keys).hex() == '7f679d90bebc24305a468d42b9d4edcd'
    assert encrypt_block(bytes([iv[0] | 0x80]) + iv[1:], keys).hex() == '7fc245a8586e6602a7bbdb2786bdc66f'
    cipher, tag = encrypt(plain, aad, TEST_KEY, iv)
    assert cipher == expected_cipher, (cipher.hex(), expected_cipher.hex())
    assert tag == expected_tag, (tag.hex(), expected_tag.hex())
    assert decrypt(cipher, aad, tag, TEST_KEY, iv) == plain
    try:
        decrypt(cipher, aad[:-1] + b'\x00', tag, TEST_KEY, iv)
    except ValueError:
        pass
    else:
        raise AssertionError('Изменённые AAD должны отвергаться')
    print('ГОСТ 34.13—2018, изменение № 1, А.2.9: Y1, Z1, шифртекст, MAC — ОК')


def main() -> None:
    ap = argparse.ArgumentParser(description='MGM / Кузнечик: шифрование с открытыми AAD')
    sub = ap.add_subparsers(dest='command', required=True)
    sub.add_parser('selftest')
    g = sub.add_parser('genkey');g.add_argument('keyfile', type=Path)
    e = sub.add_parser('encrypt')
    e.add_argument('source', type=Path);e.add_argument('aadfile', type=Path)
    e.add_argument('target', type=Path);e.add_argument('keyfile', type=Path)
    de = sub.add_parser('decrypt')
    de.add_argument('source', type=Path);de.add_argument('target', type=Path)
    de.add_argument('keyfile', type=Path)
    args = ap.parse_args()
    if args.command == 'selftest':
        selftest();return
    if args.command == 'genkey':
        if args.keyfile.exists():raise FileExistsError('Ключ уже существует')
        args.keyfile.write_text(secrets.token_hex(32) + '\n', encoding='ascii')
        print('Создан учебный ключ MGM:', args.keyfile);return
    key = bytes.fromhex(args.keyfile.read_text(encoding='ascii').strip())
    if args.target.exists():raise FileExistsError(args.target)
    if args.command == 'encrypt':
        iv = bytes([secrets.randbits(7)]) + secrets.token_bytes(15)
        plain, aad = args.source.read_bytes(), args.aadfile.read_bytes()
        cipher, tag = encrypt(plain, aad, key, iv)
        args.target.write_bytes(pack(iv, aad, cipher, tag))
        print('IV:',iv.hex(),'AAD:',len(aad),'документ:',len(plain),'MAC:',tag.hex())
    else:
        iv, aad, cipher, tag = unpack(args.source.read_bytes())
        plain = decrypt(cipher, aad, tag, key, iv)
        args.target.write_bytes(plain)
        print('Проверка MAC: ОК; документ восстановлен, байт:',len(plain))


if __name__ == '__main__':
    main()
