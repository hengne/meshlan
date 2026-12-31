/* Main program of meshlan.app: opens Terminal with the installer. A real binary, because macOS
   cannot check an app whose main program is a script. */
#include <libgen.h>
#include <mach-o/dyld.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    char path[4096], real[4096], script[8300];
    uint32_t n = sizeof path;
    if (_NSGetExecutablePath(path, &n) || !realpath(path, real)) return 1;
    snprintf(script, sizeof script, "%s/../Resources/open.sh", dirname(real));
    execl("/bin/sh", "sh", script, (char *)0);
    return 1;
}
