# UAR ARM64 移植骨架 —— MT6771 / 4.19.191 / B-slot
# 交叉编译：make CROSS=aarch64-linux-gnu-
CROSS ?= aarch64-linux-gnu-
CC    := $(CROSS)gcc
CFLAGS := -O2 -Wall -static -pthread -I. -Isrc -D_GNU_SOURCE
SRCS  := src/main.c src/uaf_143204.c src/uaf_143466.c src/leak.c src/land_cred.c
BIN   := uar419

all: $(BIN)

$(BIN): $(SRCS) src/uar.h zyb419_uar_offsets.h
	$(CC) $(CFLAGS) -o $@ $(SRCS)

# 交叉验证偏移表仍可编译（重建 offsetof 提取器）
offs-check:
	$(MAKE) -C /root/.codebuddy/artifact/2f8a7d30-9c21-4f0b-1d72-38949b1ec000/linux-4.19.191 \
		M=/root/.codebuddy/artifact/2f8a7d30-9c21-4f0b-1d72-38949b1ec000/uar_offs \
		ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- uar_offs.o

clean:
	rm -f $(BIN)

.PHONY: all clean offs-check
