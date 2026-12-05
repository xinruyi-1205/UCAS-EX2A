
#include <stdio.h>
#include <string.h>

int main(void)
{
    char buffer[100];

    printf("Please enter a string:\n");

    if (fgets(buffer, sizeof(buffer), stdin) == NULL)
    {
        fprintf(stderr, "Input error.\n");
        return 1;
    }

    if (strchr(buffer, '\n') == NULL && !feof(stdin))
    {
        fprintf(stderr, "Input too long.\n");
        return 1;
    }

    buffer[strcspn(buffer, "\n")] = '\0';

    printf("Received: %s\n", buffer);
    printf("Safe input completed.\n");

    return 0;
}




