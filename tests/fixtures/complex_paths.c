/*
 * complex_paths.c — complex multi-branch fixture for the BinCorp-Generator
 * test suite.
 *
 * Exercises many distinct input paths via a nested decision tree over three
 * symbolic inputs:
 *   - argv[1][0]  (first byte of the first CLI argument)  -> seed[0]
 *   - argv[2][0]  (first byte of the second CLI argument) -> seed[4]
 *   - stdin[0]    (first byte read from fd 0)             -> seed[8]
 *
 * It also exercises: an early return (NUL first byte), a bounded loop, a
 * switch statement, multiple input sources (argv + stdin), and default /
 * edge-case branches.
 *
 * There are 12 leaf functions, each reachable by a distinct combination of
 * the three inputs. No leaf calls another leaf, so all 12 are "leaf" targets
 * under the generator's leaf-target pruning and are all expected to be found
 * in `discovery: function` mode.
 *
 * Build: gcc -O0 -o complex_paths complex_paths.c
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* 12 leaf functions. Each returns a distinct constant. No leaf calls any
 * other leaf (required so that none is pruned as an "ancestor" target). */
static int leaf_nul(void)      { return 100; }
static int leaf_ax0(void)      { return 101; }
static int leaf_ax1(void)      { return 102; }
static int leaf_axd(void)      { return 103; }
static int leaf_ay(void)       { return 104; }
static int leaf_ad(void)       { return 105; }
static int leaf_bx(void)       { return 106; }
static int leaf_bd(void)       { return 107; }
static int leaf_c0(void)       { return 108; }
static int leaf_c1(void)       { return 109; }
static int leaf_cd(void)       { return 110; }
static int leaf_default(void)  { return 111; }

int main(int argc, char **argv) {
    char stdin_buf[16];

    /* Consume up to 16 bytes from stdin (fd 0). */
    (void)read(0, stdin_buf, sizeof(stdin_buf));

    unsigned char a0 = (unsigned char)argv[1][0];   /* seed[0] */
    unsigned char b0 = (unsigned char)argv[2][0];   /* seed[4] */
    unsigned char s0 = (unsigned char)stdin_buf[0]; /* seed[8] */

    /* Bounded loop (concrete trip count) to exercise loop handling. */
    int iterations = 0;
    for (int i = 0; i < 3; i++) {
        iterations += 1;
    }
    (void)iterations;

    /* Edge case / early return: NUL first byte. */
    if (a0 == 0) {
        leaf_nul();
        return 0;
    }

    if (a0 == 'a') {
        if (b0 == 'x') {
            if (s0 == 0) {
                leaf_ax0();
            } else if (s0 == 1) {
                leaf_ax1();
            } else {
                leaf_axd();
            }
        } else if (b0 == 'y') {
            leaf_ay();
        } else {
            leaf_ad();
        }
    } else if (a0 == 'b') {
        if (b0 == 'x') {
            leaf_bx();
        } else {
            leaf_bd();
        }
    } else if (a0 == 'c') {
        switch (s0) {
            case 0:
                leaf_c0();
                break;
            case 1:
                leaf_c1();
                break;
            default:
                leaf_cd();
                break;
        }
    } else {
        leaf_default();
    }

    return 0;
}
