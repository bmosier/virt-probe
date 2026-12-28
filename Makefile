CC      ?= cc
UNAME_S := $(shell uname -s)

BASE_CFLAGS := -std=c11 -Wall -Wextra -Wpedantic
ifeq ($(UNAME_S),Linux)
    OS_CFLAGS := -D_GNU_SOURCE
    LDFLAGS   := -lm -pthread
else ifeq ($(UNAME_S),Darwin)
    OS_CFLAGS := -D_DARWIN_C_SOURCE
    LDFLAGS   := -lm -pthread
else
    OS_CFLAGS := -D_POSIX_C_SOURCE=200809L
    LDFLAGS   := -lm -pthread
endif

CFLAGS_PROD  := -O2 $(BASE_CFLAGS) $(OS_CFLAGS)
CFLAGS_DEBUG := -O0 -g3 -fsanitize=address,undefined $(BASE_CFLAGS) $(OS_CFLAGS)

SRCS := src/main.c src/platform.c src/probes.c src/stats.c src/sha256.c
HDRS := src/platform.h src/probes.h src/stats.h src/sha256.h

TARGET       := timing_bench
TARGET_DEBUG := timing_bench_debug
TEST_BIN     := test_stats_runner

.PHONY: all debug static test clean

all: $(TARGET)

$(TARGET): $(SRCS) $(HDRS)
	$(CC) $(CFLAGS_PROD) $(SRCS) -o $(TARGET) $(LDFLAGS)

debug: $(TARGET_DEBUG)

$(TARGET_DEBUG): $(SRCS) $(HDRS)
	$(CC) $(CFLAGS_DEBUG) $(SRCS) -o $(TARGET_DEBUG) $(LDFLAGS)

# Linux-only fully static binary (ideal for running identical binary across Ubuntu/Fedora/Arch/Debian)
static: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS_PROD) -static $(SRCS) -o $(TARGET)_static $(LDFLAGS)

test: $(TARGET)
	$(CC) $(CFLAGS_PROD) tests/test_stats.c src/stats.c src/sha256.c -o $(TEST_BIN) $(LDFLAGS)
	./$(TEST_BIN)
	./$(TARGET) --samples 100 --warmup 50 --window 1 --label smoke_test --trial 1 \
		--csv smoke_test.csv --json smoke_test.json
	python3 -c "import json; d = json.load(open('smoke_test.json')); \
		assert 'metadata' in d and 'probes' in d and 'experimental_heuristic' in d; \
		print('Smoke JSON valid:', d['metadata']['architecture'], d['experimental_heuristic']['classification_hypothesis'])"
	rm -f $(TEST_BIN) smoke_test.csv smoke_test.json

clean:
	rm -f $(TARGET) $(TARGET_DEBUG) $(TARGET)_static $(TEST_BIN) smoke_test.csv smoke_test.json
