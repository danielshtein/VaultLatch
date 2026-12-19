#ifndef VL_CONTROL_H
#define VL_CONTROL_H
#include <stdint.h>
enum { VL_IDLE=0, VL_ARMED=1, VL_MOUNTED=2, VL_ROTATING=3, VL_STOP=4 };
typedef struct {
    int32_t state;
    int32_t client;
    uint64_t device;
} VLState;
int vl_watch(const char *directory, VLState *state);
#endif
