# Assembly Analysis for level0

## Overview
We disassembled the `main` function of `level0` using `gdb` (`disassemble main`). Below is the annotated assembly along with notes on how each instruction functions.

---

## Disassembled Code & Analysis

```assembly
Dump of assembler code for function main:
   0x08048ec0 <+0>:     push   ebp
   0x08048ec1 <+1>:     mov    ebp,esp
```
* **`<+0> - <+1>`**: Standard function prologue. Saves the previous stack frame pointer (`ebp`) and sets the current stack frame pointer to `esp`.

```assembly
   0x08048ec3 <+3>:     and    esp,0xfffffff0
   0x08048ec6 <+6>:     sub    esp,0x20
```
* **`<+3>`**: Aligns the stack pointer to a 16-byte boundary.
* **`<+6>`**: Allocates 32 bytes (`0x20`) on the stack for local variables and arguments.

```assembly
   0x08048ec9 <+9>:     mov    eax,DWORD PTR [ebp+0xc]
   0x08048ecc <+12>:    add    eax,0x4
   0x08048ecf <+15>:    mov    eax,DWORD PTR [eax]
   0x08048ed1 <+17>:    mov    DWORD PTR [esp],eax
   0x08048ed4 <+20>:    call   0x8049710 <atoi>
```
* **`<+9> - <+15>`**: Fetches `argv` (located at `ebp+0xc`), adds 4 bytes to reach `argv[1]`, and deregferences it to retrieve the pointer to the string argument.
* **`<+17> - <+20>`**: Places `argv[1]` as the first parameter on the stack and calls `atoi(argv[1])`.

```assembly
   0x08048ed9 <+25>:    cmp    eax,0x1a7
   0x08048ede <+30>:    jne    0x8048f58 <main+152>
```
* **`<+25>`**: Compares the integer return value of `atoi()` stored in `eax` against hexadecimal `0x1a7`.
  * `0x1a7` in decimal is **`423`**.
* **`<+30>`**: `jne` (Jump if Not Equal). If the input is NOT `423`, jumps to `<main+152>` (error path).

---

## Success Branch (`argv[1] == 423`)

```assembly
   0x08048ee0 <+32>:    mov    DWORD PTR [esp],0x80c5348
   0x08048ee7 <+39>:    call   0x8050bf0 <strdup>
   0x08048eec <+44>:    mov    DWORD PTR [esp+0x10],eax
   0x08048ef0 <+48>:    mov    DWORD PTR [esp+0x14],0x0
```
* Duplicates the string at `0x80c5348` (which points to `"/bin/sh"`) using `strdup()` and constructs an argument array for `execv` at `[esp+0x10]`.

```assembly
   0x08048ef8 <+56>:    call   0x8054680 <getegid>
   ...
   0x08048f21 <+97>:    call   0x8054700 <setresgid>
   0x08048f01 <+65>:    call   0x8054670 <geteuid>
   ...
   0x08048f3d <+125>:   call   0x8054690 <setresuid>
```
* Retrieves effective GID/UID and uses `setresgid` and `setresuid` to set permissions so the shell inherits the target user privilege.

```assembly
   0x08048f42 <+130>:   lea    eax,[esp+0x10]
   0x08048f46 <+134>:   mov    DWORD PTR [esp+0x4],eax
   0x08048f4a <+138>:   mov    DWORD PTR [esp],0x80c5348
   0x08048f51 <+145>:   call   0x8054640 <execv>
```
* Calls `execv("/bin/sh", ...)` to spawn an elevated interactive shell.

---

## Error Branch (`argv[1] != 423`)

```assembly
   0x08048f58 <+152>:   mov    eax,ds:0x80ee170
   ...
   0x08048f7b <+187>:   call   0x804a230 <fwrite>
```
* Writes `"No !\n"` to `stderr` via `fwrite` and exits with code 0.

---

## Key Takeaway
The binary acts as a simple key check. To trigger the success branch and spawn the privilege-escalated shell, we must pass `423` as `argv[1]`.