/* Read one LF-delimited text record. Accept 0..99 non-NUL bytes.
   A final line may end at EOF. Reject a missing record or a truncated line. */
#include <stdio.h>

int main(void)
{
    char line[100];
    size_t used = 0;
    int ch;
    while ((ch = getchar()) != EOF && ch != '\n') {
        if (ch == 0 || used == sizeof line - 1) {
            fputs("Invalid input.\n", stderr);
            return 1;
        }
        line[used++] = (char)ch;
    }
    if (ferror(stdin) || (ch == EOF && used == 0)) {
        fputs("No complete record.\n", stderr);
        return 1;
    }
    line[used] = '\0';
    printf("Received: %s\n", line);
    return 0;
}
