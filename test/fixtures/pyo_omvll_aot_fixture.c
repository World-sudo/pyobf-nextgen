/* Build-only fixture for the authenticated AOT LLVM pass. */

extern int pyo_aot_static_step(void *state);

__attribute__((noinline))
int pyo_aot_tx_fixture(int value) {
    int guard = pyo_aot_static_step((void *)0);
    if (value > 7) {
        return guard + value;
    }
    return guard - value;
}
