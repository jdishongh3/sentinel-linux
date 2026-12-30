CXX ?= g++
UNAME_M := $(shell uname -m)
CXXFLAGS_COMMON = -std=c++20 -Wall -Wextra -Werror -pedantic
CXXFLAGS_HARDENED = $(CXXFLAGS_COMMON) -O3 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=3
LDFLAGS_HARDENED = -shared -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack

ifeq ($(UNAME_M),x86_64)
CXXFLAGS_HARDENED += -fcf-protection=full
LDFLAGS_HARDENED += -Wl,-z,ibt -Wl,-z,shstk
else ifeq ($(UNAME_M),aarch64)
CXXFLAGS_HARDENED += -mbranch-protection=standard
endif

SRCS = elf_auditor.cpp proc_net_fs.cpp sentinel_ffi.cpp

.PHONY: all test clean

all: libsentinel_core.so

libsentinel_core.so: $(SRCS) sha256_merkle.hpp
	$(CXX) $(CXXFLAGS_HARDENED) $(SRCS) $(LDFLAGS_HARDENED) -o $@

test: elf_auditor.cpp proc_net_fs.cpp test_core.cpp sha256_merkle.hpp
	$(CXX) $(CXXFLAGS_COMMON) -O1 -g -fsanitize=address,undefined elf_auditor.cpp proc_net_fs.cpp test_core.cpp -o test_core_san
	./test_core_san
	rm -f test_core_san

clean:
	rm -f libsentinel_core.so test_core_san
