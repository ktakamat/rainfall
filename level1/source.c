#include <stdio.h>
#include <stdlib.h>

/*
** level1:
** The main function uses gets() to read input into a local buffer without boundary checks,
** causing a stack buffer overflow.
** By overwriting the return address (EIP) with the address of the run() function,
** we can execute uncalled code and spawn a shell.
*/

void run(void)
{
    fwrite("Good... Wait what?\n", 1, 19, stdout);
    system("/bin/sh");
}

int main(void)
{
    char buffer[76];
    gets(buffer);
    return (0);
}