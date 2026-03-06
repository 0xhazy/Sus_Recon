#ifndef NET_H 
#define NET_H

typedef struct 
    {
        char local_ip[64];
        int local_port;

        char remote_ip[64];
        int remote_port;

        char state[8];
        unsigned long inode;
    }tcp_entry;

int parse_tcp_table(tcp_entry **table);
const char *tcp_state(const char *hex);

#endif
    