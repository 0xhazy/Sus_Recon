#include <stdio.h>
#include <stdlib.h>

#include "../include/proc.h"
#include "../include/net.h"

int main()
{
    process_t *plist = NULL;
    tcp_entry *tcp_table = NULL;
    int tcp_count = parse_tcp_table(&tcp_table);    
    int count = get_all_processes(&plist);
    
    if(count<0)
        {
            perror("Failed to read processes");
            return 1;
        }

        printf("=== SuS_Recon Process Report ===\n\n");

        for(int i=0;i<count;i++)
        {
            print_process_info(&plist[i]);
            // sus execution path
            check_suspicious_path(plist[i].pid);

            // RWX memory detection
            check_rwxp(plist[i].pid);

            // FD + TCP correlation

            list_process_fds(plist[i].pid, tcp_table, tcp_count);
            printf("\n");
        }
        free(plist);
        free(tcp_table);
        return 0;
}