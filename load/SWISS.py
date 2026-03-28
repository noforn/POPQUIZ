import struct
from pathlib import Path
from keystone import *

ASM_FILE = Path(__file__).parent / "asm-swiss.asm"
CODE = ASM_FILE.read_text()

ks = Ks(KS_ARCH_X86, KS_MODE_64)
encoding, count = ks.asm(CODE)
instructions = ""
for dec in encoding: 
 instructions += "\\x{0:02x}".format(int(dec)).rstrip("\n")
 
print("Opcodes = (\"" + instructions + "\")")
print(f"Size: {len(encoding)} bytes.")

sh = b""
for e in encoding:
    sh += struct.pack("B", e)
    
with open("shellcode.bin", "wb") as f:
    f.write(sh)
print("[+] Raw shellcode saved to shellcode.bin")

key = b"Gdb1p_dnbp1DD@#"
enc_sh = bytearray()
shellcode_bytes = bytearray(sh)

for i in range(len(shellcode_bytes)):
    enc_sh.append(shellcode_bytes[i] ^ key[i % len(key)])

with open("enc_shellcode.bin", "wb") as f:
    f.write(enc_sh)

print(f"[+] Encrypted shellcode saved to enc_shellcode.bin")
            