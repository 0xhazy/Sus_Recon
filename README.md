# Sus_Recon

Sus_Recon is a Linux reconnaissance and security inspection tool written in C.

It inspects running processes and detects suspicious behaviors often associated with malware or post-exploitation activity.

## Features

- Process enumeration
- Open file descriptor inspection
- Deleted-but-still-open file detection
- RWX memory region detection
- TCP socket → PID correlation
- Detection of suspicious network connections

##Example Detection

PID 2314
⚠ RWX memory region detected
⚠ Deleted but still open file
🌐 External TCP connection detected

## How it Works

Sus_Recon analyzes the Linux `/proc` filesystem to gather forensic data about running processes.

It correlates:

- `/proc/[pid]/fd`
- `/proc/[pid]/maps`
- `/proc/net/tcp`

to identify suspicious behavior.

## Build

```bash
make

or

gcc -Wall -Wextra -g src/*.c -o sus_recon

##Run

sudo ./sus_recon

Root privileges allow visibility of all processes and sockets.



