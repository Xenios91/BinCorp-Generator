/*
 * Tiny shared-library fixture for the sharedlib analysis tests.
 *
 * Exports five functions with a known call structure:
 *   - add(a, b)        trivial, calls nothing
 *   - classify(x)      3-way branch, calls nothing
 *   - dispatch(x)      calls both add and classify
 *   - uses_helper(x)   calls the static internal_helper
 *   - orphan(x)        exported, but called by no other export
 *
 * internal_helper is static (non-exported) and is reachable ONLY via
 * uses_helper; orphan is reachable only from itself.
 *
 * Build: gcc -O0 -shared -fPIC -o libtest.so libtest.c
 */

int add(int a, int b) {
    return a + b;
}

int classify(int x) {
    if (x < 0) {
        return -1;
    }
    if (x == 0) {
        return 0;
    }
    return 1;
}

int dispatch(int x) {
    return add(x, 1) + classify(x);
}

static int internal_helper(int x) {
    return x * 2;
}

int uses_helper(int x) {
    return internal_helper(x) + 1;
}

int orphan(int x) {
    return x;
}
