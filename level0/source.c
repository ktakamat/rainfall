#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/*
** level0:
** Program takes the first argument, converts it with atoi(), 
** and compares it to 0x1a7 (423).
** If correct, it calls execv to spawn a shell with elevated privileges.
*/
int main(int argc, char **argv)
{
    if (argc < 2 || atoi(argv[1]) != 423) {
        printf("No !\n");
        return (1);
    }
    
    execv("/bin/sh", (char *[]){"/bin/sh", NULL});
    return (0);
}