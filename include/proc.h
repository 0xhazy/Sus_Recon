#ifndef PROC_H
#define PROC_H

#include <sys/types.h>
#include "net.h"

typedef struct
{
    int pid;
    uid_t uid;
    char cmdline[512];
}process_t;



int get_all_processes(process_t **list);
void print_process_info(const process_t *p);
void list_process_fds(int pid, tcp_entry *tcp_table, int tcp_count);
void check_rwxp(int pid);
void check_suspicious_path(int pid);

#endif