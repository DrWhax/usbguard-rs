ARCH := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/')
CLANG ?= clang
CC ?= cc

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -Wall -Wextra -Wno-unused-parameter -Werror
LOADER_CFLAGS := -O2 -Wall -Wextra -Werror

.PHONY: all clean

all: hid_keyboard_guard.bpf.o usbguard-hid-bpf

hid_keyboard_guard.bpf.o: hid_keyboard_guard.bpf.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

usbguard-hid-bpf: usbguard_hid_bpf.c
	$(CC) $(LOADER_CFLAGS) $< -lbpf -o $@

clean:
	rm -f hid_keyboard_guard.bpf.o usbguard-hid-bpf
