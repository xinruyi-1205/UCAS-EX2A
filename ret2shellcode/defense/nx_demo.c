
#include <stdio.h>

int main(void)
{
    char buffer[100];

    printf("NX protection demonstration.\n");
    printf("Please enter a string:\n");

    if (fgets(buffer, sizeof(buffer), stdin) == NULL)
    {
        return 1;
    }

    printf("Received: %s", buffer);
    printf("Program completed safely.\n");

    return 0;
}
