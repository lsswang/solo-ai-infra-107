# Build the native fingerprint matching core as a ctypes-loadable shared object.
#
# Targets:
#   make            -> build/libfp.so (and a .dylib on macOS)
#   make lib        -> alias for the shared library
#   make clean      -> remove build products
#
# No external dependencies; C11.  Optimised for a single-CPU hot loop.

CC      ?= cc
CFLAGS  ?= -O3 -march=native -fno-strict-aliasing -fPIC
CFLAGS  += -std=c11 -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion
LDFLAGS ?= -shared

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
  LIBEXT := dylib
  LINK   := -dynamiclib
else
  LIBEXT := so
  LINK   := -shared
endif

BUILD   := build
SRC     := native/fp.c
HDR     := native/fp.h
LIB     := $(BUILD)/libfp.$(LIBEXT)

.PHONY: all lib clean

all: lib

lib: $(LIB)

$(LIB): $(SRC) $(HDR)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(LINK) $(SRC) -o $@

clean:
	rm -rf $(BUILD)
