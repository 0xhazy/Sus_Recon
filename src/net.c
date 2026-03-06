#include<stdio.h>
#include<stdlib.h>
#include<string.h>

#include "../include/net.h"

static void hex_to_ip(char *hex, char *output)
{
    unsigned int b1, b2, b3, b4;
    sscanf(hex, "%2X%2X%2X%2X", &b4,&b3,&b2,&b1);
    sprintf(output, "%u.%u.%u.%u",b1,b2,b3,b4);
}


const char *tcp_state(const char *hex)
{
    if(strcmp(hex, "01") == 0) return "ESTABLISHED";
    if (strcmp(hex, "0A") == 0) return "LISTEN";
    if (strcmp(hex, "06") == 0) return "TIME_WAIT";
    return "OTHER";
}


int parse_tcp_table(tcp_entry **table)
{
    FILE *f = fopen("/proc/net/tcp", "r");
    if(!f) return -1;

    char line[512];
    int count = 0;
    int capacity = 32;

    *table = malloc(sizeof(tcp_entry) * capacity);

    fgets(line, sizeof(line), f); //Skip Header

    while(fgets(line, sizeof(line),f))
    {
        if(count >= capacity)
        {
            capacity *= 2;
            *table = realloc(*table, sizeof(tcp_entry) * capacity);
        }
        char local[64], remote[64];
        char state[8];
        unsigned long inode;
        char *colon;

        sscanf(line,"%*d: %64s %64s %2s %*s %*s %*s %*s %*s %lu", local, remote, state, &inode);
        colon = strchr(local, ':');
        *colon = '\0';

        hex_to_ip(local,(*table)[count].local_ip);
        (*table)[count].local_port = (int)strtol(colon + 1,NULL,16);

        colon = strchr(remote, ':');
        *colon = '\0';

        hex_to_ip(remote,(*table)[count].remote_ip);
        (*table)[count].remote_port = (int)strtol(colon + 1,NULL,16);

        strcpy((*table)[count].state, state);
        (*table)[count].inode = inode;

        count++;
    }
    fclose(f);
    return count;
}