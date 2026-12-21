#ifndef FORTIFY_EXIT_GUARD_H
#define FORTIFY_EXIT_GUARD_H

#ifdef __cplusplus
extern "C" {
#endif

void ExitGuard_install();
void ExitGuard_setEnabled(int enabled);

#ifdef __cplusplus
}
#endif

#endif
