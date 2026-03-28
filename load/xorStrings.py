#!/usr/bin/env python3
import sys

KEY = b"9832gf2bc29_120e9hd10c))b@@!11"

def xor_enc(s, key):
    data = s.encode('ascii')
    return bytearray(data[i] ^ key[i % len(key)] for i in range(len(data)))

def to_c_array(name, s, key):
    enc = xor_enc(s, key)
    hex_bytes = ', '.join(f'0x{b:02x}' for b in enc)
    print(f'unsigned char e_{name}[] = {{{hex_bytes}}};  // {len(s)} bytes')

strings = {
    'ntdll': 'ntdll.dll',
    'kernel32': 'kernel32.dll',
    'NtCreateSection': 'NtCreateSection',
    'NtMapViewOfSection': 'NtMapViewOfSection',
    'NtProtectVirtualMemory': 'NtProtectVirtualMemory',
    'FindFirstFileW': 'FindFirstFileW',
    'FindNextFileW': 'FindNextFileW',
    'FindClose': 'FindClose',
    'GetSystemDirectoryW': 'GetSystemDirectoryW',
    'CreateFileW': 'CreateFileW',
    'CloseHandle': 'CloseHandle',
    'GetCurrentProcess': 'GetCurrentProcess',
}

print(f'// XOR key: {KEY.decode()}')
print(f'unsigned char str_key[] = "{KEY.decode()}";')
print(f'unsigned int str_key_len = {len(KEY)};')
print()

for name, s in strings.items():
    to_c_array(name, s, KEY)