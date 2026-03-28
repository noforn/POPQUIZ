# POPQUIZ

This sample is a compatibility-aware runtime impostor implemented as a crafted VCRUNTIME140.DLL and designed to execute in the context of the signed sqlwriter.exe while preserving the export coverage needed to sustain the legitimate module load chain. 

Within that load context, the DLL decrypts an embedded shellcode blob with a hardcoded RC4-like routine, resolves sensitive APIs dynamically from obfuscated strings, enumerates eligible System32 DLLs not already loaded in-process, and stages execution through double image-section hollowing of randomly selected signed DLLs.

The payload is first written into an executable section of one mapped SEC_IMAGE view, transferred into a second mapped signed image, the initial staging copy is wiped, and execution proceeds from MEM_IMAGE-backed executable memory.

Evades Microsoft Defender with cloud-based ML protection enabled.

## Loading Flow

![Flow](./images/flow.png)
