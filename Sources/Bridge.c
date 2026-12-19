#include "Bridge.h"
#include <errno.h>
#include <stdio.h>
#include <fcntl.h>

int vl_swap_images(const char *current, const char *candidate) {
    return renamex_np(current, candidate, RENAME_SWAP) == 0 ? 0 : errno;
}
int vl_ignore_pipe_signal(int fd) {
    return fcntl(fd, F_SETNOSIGPIPE, 1);
}
