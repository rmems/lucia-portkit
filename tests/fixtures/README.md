# Test fixtures

`lucia-minimal.elf` is a synthetic Lucia-owned x86-64 ELF fixture. It contains no Sony, PlayStation, game, firmware, key, SDK, or upstream project material. Its only machine-code payload is a trivial `xor eax, eax; ret` sequence inside a minimal ELF layout, making it redistributable and suitable for public CI.

The fixture exists to exercise conversion orchestration. It is not a game, does not demonstrate gameplay, and must not be treated as boot evidence.
