// Turn LeakSanitizer off at build time for every target (ASan and UBSan stay on).
int __lsan_is_turned_off(void) { return 1; }
