#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/stat.h>
#include <limits.h>

#include "../include/proc.h"
#include "../include/net.h"

static int is_number(const char *s)
{
    if (!s || !*s)
        return 0;

    while (*s) {
        if (*s < '0' || *s > '9')
            return 0;
        s++;
    }

    return 1;
}
static uid_t get_uid_from_status(int pid)
{
    char path[256];
    snprintf(path, sizeof(path),"/proc/%d/status",pid);


    FILE *f = fopen(path, "r");
    if(!f)return 0;

    char line[256];
    uid_t uid = -1;

    while (fgets(line,sizeof(line),f))  
    {
        if (strncmp(line,"Uid:", 4) == 0)
        {
            sscanf(line, "Uid:\t%u", &uid);
            break;
        }
    }
    fclose(f);
    return uid;
}


static void get_cmdline(int pid, char *buf, size_t size)
{
    char path[256];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);


    FILE *f = fopen(path, "r");
    if(!f)
    {
        strncpy(buf,"[Unknown]",size);
        return;
    }
    fread(buf, 1, size -1, f);
    fclose(f);
}


int get_all_processes(process_t **list)
{
    DIR *dir = opendir("/proc");
    if (!dir){return -1;}

    struct dirent *entry;
    int count = 0;
    int capacity = 64;
    *list = malloc(sizeof(process_t) * capacity);
    while((entry = readdir(dir)))
    {
        if(!is_number(entry->d_name))
            {continue;}
        if(count >= capacity){
            capacity *= 2;
            *list = realloc(*list, sizeof(process_t) * capacity);
        }

        int pid = atoi(entry->d_name);

        (*list)[count].pid = pid;
        (*list)[count].uid = get_uid_from_status(pid);
        get_cmdline(pid,(*list)[count].cmdline, sizeof((*list)[count].cmdline));
        count++;
    }

    closedir(dir);
    return count;
}

void print_process_info(const process_t *p)
{
    printf("PID: %d | UID: %d | CMD: %s\n",p->pid,p->uid,p->cmdline);
}





void list_process_fds(int pid,tcp_entry *tcp_table,int tcp_count)
{
    char path[256];
    snprintf(path, sizeof(path), "/proc/%d/fd", pid);

    DIR *dir = opendir(path);

    if(!dir){return;}

    struct dirent *entry;

    printf("  Open FDs:\n");

    while((entry = readdir(dir)))
    {
        if(entry->d_name[0] == '.')
            {continue;}
        
            char fdpath[512];
            char target[512];

            snprintf(fdpath, sizeof(fdpath),"%s/%s",path,entry->d_name);

            ssize_t len = readlink(fdpath,target,sizeof(target)-1);

            if(len != -1){

                target[len] = '\0';
                //printf("  FD %s -> %s\n", entry->d_name,target);

                unsigned long inode;
                if(sscanf(target,"socket:[%lu]", &inode) == 1)
                {
                    for(int i = 0;i < tcp_count;i++)
                    {
                        if(tcp_table[i].inode == inode)
                        {
                            printf( "   🌐 TCP: %s:%d -> %s:%d | state: %s\n",
                                    tcp_table[i].local_ip,
                                    tcp_table[i].local_port,
                                    tcp_table[i].remote_ip,
                                    tcp_table[i].remote_port,
                                    tcp_state(tcp_table[i].state));
                        }
                    }
                }
            }
            
    }
    closedir(dir);
}

//Detect rwxp Memory Regions

void check_rwxp(int pid)
{
    char path[256];
    snprintf(path,sizeof(path),"/proc/%d/maps",pid);

    FILE *f = fopen(path,"r");

    if(!f)return;
    char line[256];
    while(fgets(line,sizeof(line),f))
    {
        char perms[5];
        char pathaame[256];
        // Extract the permissions field
        if (sscanf(line, "%*s %4s", perms) == 1)
        {

            if (strcmp(perms, "rwxp") == 0)
            {

                printf("  ⚠ PID %d has RWXP memory region!\n", pid);
                int fields = sscanf(line,"%*s %*s %*s %*s %*s %255s",pathaame);
                if(fields == 1)
                {
                    printf("file path:%s",pathaame);
                }
                printf("    -> %s", line);
            }
        }
    }


    fclose(f);
}

void check_suspicious_path(int pid)
{
    char path[256];
    char exe_path[_PC_PATH_MAX];

    snprintf(path,sizeof(path),"/proc/%d/exe",pid);

    ssize_t len = readlink(path, exe_path, sizeof(exe_path) - 1);
    if(len ==-1)
    return;

    exe_path[len]='\0';

    if(strstr(exe_path, "/tmp/") || strstr(exe_path,"/dev/shm/") || strstr(exe_path, "/."))
    {
        printf("⚠ Suspicious execution path: %s\n", exe_path);
    }


}