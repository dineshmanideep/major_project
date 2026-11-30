CC      ?= gcc
CFLAGS  ?= -O2 -g -std=c11 -Wall -Wextra -Wno-unused-parameter -D_DEFAULT_SOURCE
INCLUDE  = -Icore -Ithird_party/cjson -Ithird_party/pqclean/common
BUILD   ?= build

CORE = $(wildcard core/*.c) host/platform_posix.c third_party/cjson/cJSON.c third_party/pqclean/common/fips202.c \
       $(wildcard third_party/pqclean/mlkem512/*.c) $(wildcard third_party/pqclean/mldsa44/*.c)
OBJ  = $(CORE:%.c=$(BUILD)/%.o)
LIBS = -lmbedcrypto -lm

all: $(BUILD)/mp1-device $(BUILD)/mp1-harness
$(BUILD)/mp1-device: $(OBJ) $(BUILD)/host/main.o
	$(CC) $(CFLAGS) $^ -o $@ -lmosquitto $(LIBS)
$(BUILD)/mp1-harness: $(OBJ) $(BUILD)/tests/harness.o
	$(CC) $(CFLAGS) $^ -o $@ $(LIBS)
$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDE) -c $< -o $@
clean:
	rm -rf $(BUILD)
