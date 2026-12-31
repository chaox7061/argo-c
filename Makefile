CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -O2 -g
OBJS = token.o capnp.o rpc.o dns.o sha1.o vless.o xhttp.o

all: run_tests dump

run_tests: test_main.o $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

dump: dump.o $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

test: run_tests
	./run_tests

clean:
	rm -f *.o run_tests dump

.PHONY: all test clean
