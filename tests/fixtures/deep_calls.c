/*
 * deep_calls.c — deep, BRANCHING nested-call fixture for the
 * BinCorp-Generator test suite.
 *
 * Unlike the old single-chain version (main -> level1 -> ... -> level5),
 * this is a BRANCHING call graph (a tree/DAG): several functions have
 * MULTIPLE outgoing call edges, and different branches of the same function
 * call DIFFERENT deeper-level functions (or the same function with different
 * arguments). That is what makes path enumeration genuinely complex: the
 * analyzer must explore many distinct call sequences, not one chain.
 *
 * Call-depth structure (five levels of nested calls below main; the maximum
 * depth below main is still 5):
 *
 *   main()                                        [depth 0]
 *     └─> level1(seed)                            [depth 1]  2 call edges
 *           ├─> level2(seed)                      [depth 2]  2 call edges
 *           │     ├─> level3(a)                   [depth 3]  3 call edges
 *           │     │     ├─ (loop) level5(b+i)     [depth 5]  leaf
 *           │     │     ├─> level4a(b*2)          [depth 4]  2 call edges
 *           │     │     └─> level4b(b*2-1)        [depth 4]  2 call edges
 *           │     └─> level3a(a+1)                [depth 3]  2 call edges
 *           │           ├─> level4a(b*2)          [depth 4]
 *           │           └─> level4b(b*2+1)        [depth 4]
 *           └─> level2a(seed+1)                   [depth 2]  2 call edges
 *                 ├─> level3a(a)                  [depth 3]
 *                 └─> level3b(a+1)                [depth 3]  3 call edges
 *                       ├─ (loop) level5b(b+i)    [depth 5]  leaf
 *                       ├─> level4(b*2)           [depth 4]  3 call edges
 *                       └─> level4b(b*2+1)        [depth 4]
 *
 *   level4(c)    -> level5(c*2) | level5a(c*2+1) | level5b(c*2-1)
 *   level4a(c)   -> level5a(c*2) | level5b(c*2+1)
 *   level4b(c)   -> level5(c*2) | level5b(c*2+1)
 *   level5(d), level5a(d), level5b(d)  -> leaves (call nothing)
 *
 * Outgoing call edges per function (the branching call graph):
 *   main    : 1  (level1)
 *   level1  : 2  (level2, level2a)
 *   level2  : 2  (level3, level3a)
 *   level2a : 2  (level3a, level3b)
 *   level3  : 3  (level5 [inside loop], level4a, level4b)
 *   level3a : 2  (level4a, level4b)
 *   level3b : 3  (level5b [inside loop], level4, level4b)
 *   level4  : 3  (level5, level5a, level5b)
 *   level4a : 2  (level5a, level5b)
 *   level4b : 2  (level5, level5b)
 *   level5, level5a, level5b : 0 (leaves)
 *
 * Branch points (source-level conditional decisions: each `if`, each
 * `else-if`, and each loop condition):
 *   level1: 2, level2: 2, level2a: 2, level3: 4, level3a: 2, level3b: 3,
 *   level4: 3, level4a: 2, level4b: 2, level5: 1, level5a: 1, level5b: 1
 *   TOTAL: 25 branch points. This matches the 25 conditional jumps in the
 *   level* functions' disassembly (main adds 1 more for the argc check).
 *
 * Loops: 2 bounded loops, each making a nested call every iteration:
 *   - level3  : `for (i = 0; i < 2; i++) acc += level5(b + i);`
 *   - level3b : `for (i = 0; i < 2; i++) acc += level5b(b + i);`
 *   Both have a fixed trip count of 2 (no unbounded loops, no recursion).
 *
 * Data dependency: in every level1..level4 function, at least one branch
 * condition depends on the value RETURNED by a deeper-level call (data
 * flowing back up the call chain), combined with integer arithmetic
 * (addition, multiplication, subtraction, modulo, and division) so the
 * per-path values are non-trivial. The first branch in each function keys
 * off the incoming argument (mod/parity), the later branch keys off the
 * accumulated/returned value from the deeper calls.
 *
 * main() takes an optional CLI argument that seeds the graph (default 7), so
 * the fixture is deterministic by default (no arguments -> fixed output) but
 * input-sensitive when an argument is supplied, giving the path analyzer
 * many distinct paths to traverse.
 *
 * What the analyzer should observe:
 *   - A call graph of depth 5 below main, but BRANCHING (a tree/DAG), not a
 *     single chain: 13 functions in total, with multiple outgoing call edges
 *     from level1..level4 (see the table above).
 *   - 25 source-level branch points spread across all 12 non-main functions
 *     (main has 1 more for the argc check), plus 2 bounded loops (each with a
 *     nested call).
 *   - Data flowing back up: shallower branches depend on deeper return values.
 *   - 1280 distinct source-level execution paths (branch-decision sequences)
 *     through the call graph from level1 (2560 including main's argc branch):
 *     a real stress test, but finite and bounded.
 *   - The program prints a single deterministic integer to stdout and exits 0.
 *
 * Build: gcc -O0 -g -o deep_calls deep_calls.c
 */
#include <stdio.h>
#include <stdlib.h>

/* Level 5 (leaf): calls nothing. Branches on the parity of `d` and returns a
 * value derived from integer arithmetic (not a trivial constant). */
static int level5(int d) {
    if (d % 2 == 0) {
        return d * 3;
    }
    return d * 5 + 1;
}

/* Level 5a (leaf): calls nothing. Branches on `d % 3`. */
static int level5a(int d) {
    if (d % 3 == 0) {
        return d * 2 + 1;
    }
    return d * 4 - 1;
}

/* Level 5b (leaf): calls nothing. Branches on the sign of `d`; uses division
 * so the fixture exercises add/mul/sub/mod/div. */
static int level5b(int d) {
    if (d > 0) {
        return d / 2;
    }
    return d * 3 + 2;
}

/* Level 4: 3-way branch (if/else-if/else) on `c % 3`, each arm calling a
 * DIFFERENT leaf (level5 / level5a / level5b); then a final branch on the
 * leaf's return value. 3 branch points, 3 outgoing call edges. */
static int level4(int c) {
    int sub;
    if (c % 3 == 0) {
        sub = level5(c * 2);
    } else if (c % 3 == 1) {
        sub = level5a(c * 2 + 1);
    } else {
        sub = level5b(c * 2 - 1);
    }
    if (sub > 30) {
        return sub - c;
    }
    return sub + c;
}

/* Level 4a: 2-way branch on `c % 2`, each arm calling a different leaf
 * (level5a / level5b); then a final branch on the return value.
 * 2 branch points, 2 outgoing call edges. */
static int level4a(int c) {
    int sub;
    if (c % 2 == 0) {
        sub = level5a(c * 2);
    } else {
        sub = level5b(c * 2 + 1);
    }
    if (sub > 25) {
        return sub - c;
    }
    return sub + c;
}

/* Level 4b: 2-way branch on `c % 2`, each arm calling a different leaf
 * (level5 / level5b); then a final branch on the return value.
 * 2 branch points, 2 outgoing call edges. */
static int level4b(int c) {
    int sub;
    if (c % 2 == 0) {
        sub = level5(c * 2);
    } else {
        sub = level5b(c * 2 + 1);
    }
    if (sub > 25) {
        return sub - c;
    }
    return sub + c;
}

/* Level 3: 3-way branch (if/else-if/else) on `b % 3`. The first arm contains
 * a bounded loop (2 iterations) that makes a nested call to level5 each
 * iteration, then calls level4a; the other arms call level4a / level4b. A
 * final branch depends on the accumulated + returned value.
 * 3 branch points, 3 outgoing call edges (level5 in loop, level4a, level4b),
 * 1 bounded loop. */
static int level3(int b) {
    int acc = 0;
    int sub;
    if (b % 3 == 0) {
        for (int i = 0; i < 2; i++) {
            acc += level5(b + i);
        }
        sub = level4a(b * 2);
    } else if (b % 3 == 1) {
        sub = level4a(b * 2 + 1);
    } else {
        sub = level4b(b * 2 - 1);
    }
    if (acc + sub > 40) {
        return acc + sub - b;
    }
    return acc + sub + b;
}

/* Level 3a: 2-way branch on `b % 2`, each arm calling a different level-4
 * function (level4a / level4b); then a final branch on the return value.
 * 2 branch points, 2 outgoing call edges. */
static int level3a(int b) {
    int sub;
    if (b % 2 == 0) {
        sub = level4a(b * 2);
    } else {
        sub = level4b(b * 2 + 1);
    }
    if (sub > 20) {
        return sub - b;
    }
    return sub + b;
}

/* Level 3b: starts with a bounded loop (2 iterations) that makes a nested
 * call to level5b each iteration; then a 2-way branch on `b % 2` whose arms
 * call different level-4 functions (level4 / level4b); then a final branch on
 * the accumulated + returned value.
 * 2 branch points, 3 outgoing call edges (level5b in loop, level4, level4b),
 * 1 bounded loop. */
static int level3b(int b) {
    int acc = 0;
    int sub;
    for (int i = 0; i < 2; i++) {
        acc += level5b(b + i);
    }
    if (b % 2 == 0) {
        sub = level4(b * 2);
    } else {
        sub = level4b(b * 2 + 1);
    }
    if (acc + sub > 35) {
        return acc + sub - b;
    }
    return acc + sub + b;
}

/* Level 2: 2-way branch on `a % 2`, each arm calling a different level-3
 * function (level3 / level3a); then a final branch on the return value.
 * 2 branch points, 2 outgoing call edges. */
static int level2(int a) {
    int sub;
    if (a % 2 == 0) {
        sub = level3(a);
    } else {
        sub = level3a(a + 1);
    }
    if (sub > 60) {
        return sub - a;
    }
    return sub + a;
}

/* Level 2a: 2-way branch on `a % 2`, each arm calling a different level-3
 * function (level3a / level3b); then a final branch on the return value.
 * 2 branch points, 2 outgoing call edges. */
static int level2a(int a) {
    int sub;
    if (a % 2 == 0) {
        sub = level3a(a);
    } else {
        sub = level3b(a + 1);
    }
    if (sub > 60) {
        return sub - a;
    }
    return sub + a;
}

/* Level 1: 2-way branch on `seed % 2`, each arm calling a different level-2
 * function (level2 / level2a); then a final branch on the return value.
 * 2 branch points, 2 outgoing call edges. */
static int level1(int seed) {
    int sub;
    if (seed % 2 == 0) {
        sub = level2(seed);
    } else {
        sub = level2a(seed + 1);
    }
    if (sub > 100) {
        return sub - seed;
    }
    return sub + seed;
}

int main(int argc, char **argv) {
    int seed = 7;
    if (argc > 1) {
        seed = atoi(argv[1]);
    }
    int result = level1(seed);
    printf("deep_calls result=%d\n", result);
    return 0;
}
