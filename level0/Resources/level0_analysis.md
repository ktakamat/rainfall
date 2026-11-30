# Assembly Analysis for level0

## 1. Entry & Argument Parsing (`atoi`)

```assembly
0x08048ec9 <+9>:     mov    eax,DWORD PTR [ebp+0xc]
0x08048ecc <+12>:    add    eax,0x4
0x08048ecf <+15>:    mov    eax,DWORD PTR [eax]
0x08048ed1 <+17>:    mov    DWORD PTR [esp],eax
0x08048ed4 <+20>:    call   0x8049710 <atoi>
```

- Retrieves `argv[1]` (the first command-line argument) and passes it to `atoi()`.
- Converts the input string into an integer and stores the result in `eax`.

## 2. Key Comparison

```assembly
0x08048ed9 <+25>:    cmp    eax,0x1a7
0x08048ede <+30>:    jne    0x8048f58 <main+152>
```

- Compares `eax` with `0x1a7` (423 in decimal).
- If `eax != 423`, `jne` jumps to `<main+152>` and prints `"No !\n"`.

## 3. Privilege Escalation & Shell Execution (`argv[1] == 423`)

```assembly
0x08048ee0 <+32>:    mov    DWORD PTR [esp],0x80c5348
0x08048ee7 <+39>:    call   0x8050bf0 <strdup>
...
0x08048f21 <+97>:    call   0x8054700 <setresgid>
...
0x08048f3d <+125>:   call   0x8054690 <setresuid>
...
0x08048f4a <+138>:   mov    DWORD PTR [esp],0x80c5348
0x08048f51 <+145>:   call   0x8054640 <execv>
```

- `0x80c5348` points to the string `"/bin/sh"`.
- Sets the effective group/user IDs (`setresgid`, `setresuid`) to match the SUID owner (`level1`).
- Executes `/bin/sh` via `execv()`, spawning a shell with `level1` privileges.

## Conclusion

The binary expects a single argument that, once converted to an integer via `atoi()`,
must equal **423**. When this condition is met, the program drops its privileges to
`level1` (via `setresgid` / `setresuid`) and spawns a shell with `execv("/bin/sh")`.

**Exploit:**
```bash
./level0 423
```
