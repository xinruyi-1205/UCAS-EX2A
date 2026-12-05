
#include <stdio.h>

int process_input(const char *input)
{
    char buffer[64];

    int n = snprintf(buffer, sizeof(buffer), "%s", input);

    if (n < 0 || n >= (int)sizeof(buffer))
    {
        fprintf(stderr, "Invalid input length.\n");
        return 1;
    }

    printf("Received: %s\n", buffer);
    return 0;
}

int handle_request(const char *input)
{
    printf("Handling request...\n");
    return process_input(input);
}

int main(int argc, char *argv[])
{
    if (argc != 2)
    {
        printf("Usage: %s <input>\n", argv[0]);
        return 1;
    }

    printf("Stack frame demonstration.\n");

    return handle_request(argv[1]);
}
