"""Имитовставка ОМАС1 / СМАС для «Кузнечика», ГОСТ 34.13—2018, 5.6."""
from __future__ import annotations

import argparse
import hashlib
import secrets
from pathlib import Path

from kuznechik_ctr import TEST_KEY, encrypt_block, round_keys, xor

BLOCK = 16
TAG = 8  # s = 64 бита, как в контрольном примере ГОСТ.


def double(block: bytes) -> bytes:
    """Сдвиг на бит в GF(2^128) с константой B128 = 0x87."""
    if len(block) != BLOCK:
        raise ValueError('Ожидается 16-байтный блок')
    value = int.from_bytes(block, 'big')
    shifted = (value << 1) & ((1 << 128) - 1)
    if value >> 127:
        shifted ^= 0x87
    return shifted.to_bytes(BLOCK, 'big')


def subkeys(keys: list[bytes]) -> tuple[bytes, bytes, bytes]:
    r = encrypt_block(bytes(BLOCK), keys)
    k1 = double(r)
    k2 = double(k1)
    return r, k1, k2


def imito(data: bytes, key: bytes, tag_size: int = TAG) -> bytes:
    if not 1 <= tag_size <= BLOCK:
        raise ValueError('Длина имитовставки должна быть от 1 до 16 байт')
    keys = round_keys(key)
    _, k1, k2 = subkeys(keys)
    blocks = [data[i:i + BLOCK] for i in range(0, len(data), BLOCK)]
    if not blocks:
        blocks = [b'']
    state = bytes(BLOCK)
    for part in blocks[:-1]:
        state = encrypt_block(xor(state, part), keys)
    last = blocks[-1]
    if len(last) == BLOCK:
        final = xor(last, k1)
    else:
        padded = last + b'\x80' + bytes(BLOCK - len(last) - 1)
        final = xor(padded, k2)
    return encrypt_block(xor(state, final), keys)[:tag_size]


def selftest() -> None:
    keys = round_keys(TEST_KEY)
    r, k1, k2 = subkeys(keys)
    assert r.hex() == '94bec15e269cf1e506f02b994c0a8ea0'
    assert k1.hex() == '297d82bc4d39e3ca0de0573298151dc7'
    assert k2.hex() == '52fb05789a73c7941bc0ae65302a3b8e'
    plain = bytes.fromhex(
        '1122334455667700ffeeddccbbaa9988'
        '00112233445566778899aabbcceeff0a'
        '112233445566778899aabbcceeff0a00'
        '2233445566778899aabbcceeff0a0011'
    )
    assert imito(plain, TEST_KEY).hex() == '336f4d296059fbe3'
    assert imito(plain + b'\x01', TEST_KEY) != imito(plain, TEST_KEY)
    print('ГОСТ 34.13—2018, А.2.7: R, K1, K2, MAC — ОК')


def main() -> None:
    ap = argparse.ArgumentParser(description='Имитовставка Кузнечик / ОМАС1')
    sub = ap.add_subparsers(dest='command', required=True)
    sub.add_parser('selftest')
    g = sub.add_parser('genkey');g.add_argument('keyfile', type=Path)
    c = sub.add_parser('compare')
    c.add_argument('original', type=Path)
    c.add_argument('changed', type=Path)
    c.add_argument('keyfile', type=Path)
    c.add_argument('reportfile', type=Path)
    args = ap.parse_args()
    if args.command == 'selftest':
        selftest();return
    if args.command == 'genkey':
        if args.keyfile.exists():
            raise FileExistsError('Ключ уже существует')
        args.keyfile.write_text(secrets.token_hex(32) + '\n', encoding='ascii')
        print('Создан отдельный ключ имитовставки:', args.keyfile);return
    key = bytes.fromhex(args.keyfile.read_text(encoding='ascii').strip())
    original = args.original.read_bytes()
    changed = args.changed.read_bytes()
    mac1, mac2 = imito(original, key), imito(changed, key)
    text = '\n'.join([
        'ЛР 2.2. Имитовставка Кузнечик / ОМАС1, s = 64 бита',
        'Документы — учебные макеты по варианту 19, не подписанные подлинники.',
        f'Ключ: {args.keyfile.name}; SHA-256 ключа (первые 16 знаков): {hashlib.sha256(key).hexdigest()[:16]}',
        f'Исходный файл: {args.original.name}',
        f'Размер: {len(original)} байт',
        f'SHA-256: {hashlib.sha256(original).hexdigest()}',
        f'Имитовставка: {mac1.hex()}',
        f'Изменённый файл: {args.changed.name}',
        f'Размер: {len(changed)} байт',
        f'SHA-256: {hashlib.sha256(changed).hexdigest()}',
        f'Имитовставка: {mac2.hex()}',
        f'Сравнение: {"коды различаются, изменение обнаружено" if mac1 != mac2 else "коды совпали"}',
        '',
    ])
    args.reportfile.write_text(text, encoding='utf-8')
    print(text)


if __name__ == '__main__':
    main()
