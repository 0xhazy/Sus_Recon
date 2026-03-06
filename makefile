CC=gcc
CFLAGS=-Wall -Wextra -g

#SRC=src/main.c src/proc.c src/net.c
SRC=src/*.c
OUT=sus_recon

all:
	$(CC) $(CFLAGS) $(SRC) -o $(OUT)

clean:
	rm -f $(OUT)