#include "Control.h"
#include <sys/stat.h>
#include <sys/file.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

// The read end is private to this process. No names, passwords or notes
// travel on this pipe. Keep the directory locked through recovery.
static int change(VLState *s, const char *cmd) {
    if (!strcmp(cmd,"STOP\n")) { s->state=VL_STOP; return 0; }
    if (s->state==VL_IDLE && !strcmp(cmd,"ARM\n")) { s->state=VL_ARMED; return 1; }
    if (s->state==VL_MOUNTED && !strcmp(cmd,"ROTATE\n")) {
        s->state=VL_ROTATING; s->client=0; s->device=0; return 1;
    }
    if (cmd[0]!='D' && cmd[0]!='P') return -1;
    if (cmd[1]<'0' || cmd[1]>'9') return -1;
    errno=0;
    char *end=NULL;
    unsigned long long n=strtoull(cmd+1,&end,10);
    if (errno || !end || strcmp(end,"\n") || !n) return -1;
    if (cmd[0]=='D' && s->state==VL_ARMED) {
        s->state=VL_MOUNTED; s->device=n; return 1;
    }
    if (cmd[0]=='P' && n>1 && n<=INT_MAX && s->state==VL_MOUNTED && !s->client) {
        s->client=(int32_t)n; return 1;
    }
    return -1;
}
int vl_watch(const char *directory, VLState *s) {
    *s=(VLState){0};
    int fd=open(directory,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    struct stat st;
    if (fd<0 || fstat(fd,&st) || st.st_uid!=geteuid() || (st.st_mode&0077)) {
        if (fd>=0) close(fd);
        return -1;
    }
    int lock=openat(fd,"Session.lock",O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600);
    close(fd);
    if (lock<0 || fstat(lock,&st) || !S_ISREG(st.st_mode) || st.st_nlink!=1 ||
        st.st_uid!=geteuid() || (st.st_mode&0077) || flock(lock,LOCK_EX|LOCK_NB)) return -1;
    if (write(STDOUT_FILENO,"R",1)!=1) return -1;
    char line[48];
    while (fgets(line,sizeof(line),stdin)) {
        int step=change(s,line);
        if (step==0) return 0;
        if (step<0) break;
    }
    return s->state==VL_IDLE ? 0 : 1;
}
