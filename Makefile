CC = gcc
# Dependency hints; override on the command line if nghttp2/OpenSSL headers
# and libs are not in the default system paths, e.g.:
#   make DEP_INC=-I/opt/include DEP_LIB=-L/opt/lib
DEP_INC ?=
DEP_LIB ?=
CFLAGS = -std=c11 -Wall -Wextra -O2 -g -D_GNU_SOURCE $(DEP_INC)
LDLIBS = $(DEP_LIB) -lnghttp2 -lssl -lcrypto -lpthread
OBJS = token.o capnp.o rpc.o dns.o sha1.o vless.o xhttp.o net.o stream.o

all: argo-c run_tests dump

argo-c: main.o conn.o forward.o vless_srv.o xhttp_srv.o $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

run_tests: test_main.o $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

dump: dump.o $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

test: run_tests
	./run_tests

clean:
	rm -f *.o argo-c run_tests dump

.PHONY: all test clean
