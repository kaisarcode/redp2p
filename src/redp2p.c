/**
 * redp2p.c - Command line interface to REDP2P.
 * Summary: Command line interface to REDP2P.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "libredp2p.h"
#include <stdio.h>
#include <string.h>

/**
 * Print CLI metadata or diagnose an unavailable operation.
 * @return Zero for help or version and two for invalid arguments.
 */
int main(int argc, char **argv) {
    if (argc == 2 && (!strcmp(argv[1], "-v") || !strcmp(argv[1], "--version"))) {
        puts(kc_redp2p_version());
        return 0;
    }
    if (argc == 2 && (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help"))) {
        puts("Usage: redp2p --help | --version");
        puts("Index, publisher and consumer commands are under development.");
        return 0;
    }
    fputs("redp2p: unsupported command; see --help\n", stderr);
    return 2;
}
