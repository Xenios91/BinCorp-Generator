/*
 * Tiny deterministic fixture for the BinCorp-Generator test suite.
 *
 * A branch on argv[1] selects one of four functions; a read(0, ...) call
 * consumes stdin so the symbolic-stdin path is exercised.
 *
 * Build: gcc -O0 -o branch_prog branch_prog.c
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int path_one(void) {
    return 1;
}

static int path_two(void) {
    return 2;
}

static int path_three(void) {
    return 3;
}

static int path_four(void) {
    return 4;
}

int main(int argc, char **argv) {
    int choice = 0;
    char stdin_buf[16];

    if (argc > 1) {
        if (argv[1][0] == 'a') {
            choice = 1;
        } else if (argv[1][0] == 'b') {
            choice = 2;
        } else if (argv[1][0] == 'c') {
            choice = 3;
        } else if (argv[1][0] == 'd') {
            choice = 4;
        }
    }

    /* Consume up to 16 bytes from stdin (fd 0). */
    (void)read(0, stdin_buf, sizeof(stdin_buf));

    switch (choice) {
        case 1:
            path_one();
            break;
        case 2:
            path_two();
            break;
        case 3:
            path_three();
            break;
        case 4:
            path_four();
            break;
        default:
            break;
    }

    return 0;
}
