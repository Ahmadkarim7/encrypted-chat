"""Shared non-cryptographic serialization helpers."""
import base64
import json
import re


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def unb64(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError('Expected base64 string')
    return base64.b64decode(value, validate=True)


def encode(packet: dict) -> str:
    return 'E2EE1 ' + b64(canonical(packet))


def decode(payload: str) -> dict:
    prefix, sep, body = payload.partition(' ')
    if prefix != 'E2EE1' or not sep:
        raise ValueError('Not an E2EE packet')
    packet = json.loads(unb64(body))
    if not isinstance(packet, dict):
        raise ValueError('Expected object')
    return packet


def valid_username(name: str) -> bool:
    return isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,32}', name) is not None and name not in {'.', '..'}
