# POPQUIZ

A legitimate Microsoft-signed binary (sqlwriter.exe) is abused to sideload a crafted vcruntime140.dll, which decrypts an embedded shellcode blob and executes it via DLL hollowing into a freshly mapped sacrificial Microsoft-signed DLL, executing entirely within Image-backed memory.

Evades Microsoft Defender with cloud-based ML protection enabled.

## DLL Sideloading

![Sideloading](./images/sideload.png)

## DLL Hollowing

![Hollowing](./images/hollowing.png)