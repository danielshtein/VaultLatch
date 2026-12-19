#include "../../Guard/Control.h"
#include <stdio.h>
int main(int argc,char **argv) {
    if (argc!=2) return 2;
    VLState session;
    int rc=vl_watch(argv[1], &session);
    if (rc<0) return 1;
    printf("%d %d %d %llu\n",rc,session.state,session.client,(unsigned long long)session.device);
    return 0;
}
