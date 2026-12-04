## Makefile
## Summary: Cross-compiles redp2p with its source dependencies.
##
## Author:  KaisarCode
## Website: https://kaisarcode.com
## License: https://www.gnu.org/licenses/lgpl-3.0.html

BIN_DIR := bin
BUILD_DIR := .build
DIST_DIR := dist
WINE ?= wine
VALGRIND ?= valgrind
VALGRIND_FLAGS ?= --tool=memcheck --leak-check=full --show-leak-kinds=all --track-origins=yes --error-exitcode=99
WINE_X86_64_CC ?= x86_64-w64-mingw32-gcc
WINE_BIN_PATH ?= $(shell winepath -w "$(CURDIR)/$(BIN_DIR)/windows/x86_64" 2>/dev/null)
WINE_CLI_PATH ?= $(shell winepath -w "$(CURDIR)/$(BIN_DIR)/windows/x86_64/redp2p.exe" 2>/dev/null)
WINE_GCC_LIB_PATH ?= $(shell winepath -w "$(dir $(shell $(WINE_X86_64_CC) -print-file-name=libgcc_s_seh-1.dll))" 2>/dev/null)
KC_VERSION := $(shell sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' manifest.json)
ifeq ($(strip $(KC_VERSION)),)
$(error Missing version in manifest.json)
endif

OSXCROSS_ROOT ?= $(HOME)/.local/share/osxcross/target
OSXCROSS_X86_64_AR := $(shell ls "$(OSXCROSS_ROOT)"/bin/x86_64-apple-darwin*-ar 2>/dev/null | sort -V | tail -n 1)
OSXCROSS_AARCH64_AR := $(shell ls "$(OSXCROSS_ROOT)"/bin/aarch64-apple-darwin*-ar 2>/dev/null | sort -V | tail -n 1)
IOS_DEPLOYMENT_TARGET ?= 13.0
IPHONEOS_SDK ?= $(shell ls -d "$(OSXCROSS_ROOT)"/SDK/iPhoneOS*.sdk 2>/dev/null | sort -V | tail -n 1)
IPHONESIMULATOR_SDK ?= $(shell ls -d "$(OSXCROSS_ROOT)"/SDK/iPhoneSimulator*.sdk 2>/dev/null | sort -V | tail -n 1)
OSXCROSS_IOS_AARCH64_CC := $(OSXCROSS_ROOT)/bin/ios64-clang
OSXCROSS_IOSSIM_AARCH64_CC := $(OSXCROSS_ROOT)/bin/iossim64-clang
OSXCROSS_IOSSIM_X86_64_CC := $(OSXCROSS_ROOT)/bin/iossimx64-clang

ANDROID_HOME ?= $(HOME)/.local/share/android-sdk
NDK_VERSION ?= 27.2.12479018
NDK_BIN ?= $(ANDROID_HOME)/ndk/$(NDK_VERSION)/toolchains/llvm/prebuilt/linux-x86_64/bin
ANDROID_API ?= 21

NATIVE_ARCH := $(shell uname -m)
NATIVE_SYSTEM := $(shell uname -s)
ifeq ($(NATIVE_ARCH),amd64)
NATIVE_ARCH := x86_64
endif
ifeq ($(NATIVE_ARCH),arm64)
NATIVE_ARCH := aarch64
endif
ifeq ($(NATIVE_ARCH),armv7l)
NATIVE_ARCH := armv7
endif
NATIVE_PLATFORM := linux
ifeq ($(NATIVE_SYSTEM),Darwin)
NATIVE_PLATFORM := macos
endif
ifneq ($(filter MINGW% MSYS% CYGWIN%,$(NATIVE_SYSTEM)),)
NATIVE_PLATFORM := windows
endif
NATIVE_TARGET := $(NATIVE_PLATFORM)/$(NATIVE_ARCH)

LINUX_TARGETS := linux/x86_64 linux/i686 linux/aarch64 linux/armv7 \
    linux/armv7hf linux/riscv64 linux/powerpc64le linux/mips \
    linux/mipsel linux/mips64el linux/s390x linux/loongarch64
WINDOWS_TARGETS := windows/x86_64 windows/i686
MACOS_TARGETS := macos/x86_64 macos/aarch64
IOS_TARGETS := ios/aarch64 iossim/aarch64 iossim/x86_64
ANDROID_TARGETS := android/aarch64 android/armv7
SUPPORTED_TARGETS := $(LINUX_TARGETS) $(WINDOWS_TARGETS) \
    $(MACOS_TARGETS) $(IOS_TARGETS) $(ANDROID_TARGETS)
DARWIN_SYSTEM_LIBS := -Wl,-framework,Security -Wl,-framework,CoreFoundation \
    -Wl,-framework,SystemConfiguration -lm
DIST_ENTRY = $(strip $(if $(filter windows/%,$(1)),redp2p.exe,\
    $(if $(filter ios/% iossim/%,$(1)),redp2p.app,redp2p)))

.DEFAULT_GOAL := $(NATIVE_TARGET)
.PHONY: all test wine valgrind test-wine clean dist build-target check-deps deps-build \
    deps $(SUPPORTED_TARGETS)

ifneq ($(filter dist,$(MAKECMDGOALS)),)
DIST_TARGETS := $(filter $(SUPPORTED_TARGETS),$(MAKECMDGOALS))
ifneq ($(filter all,$(MAKECMDGOALS)),)
DIST_TARGETS := $(foreach target,$(SUPPORTED_TARGETS),\
    $(if $(wildcard $(BIN_DIR)/$(target)/$(call DIST_ENTRY,$(target))),$(target)))
else ifeq ($(strip $(DIST_TARGETS)),)
DIST_TARGETS := $(NATIVE_TARGET)
endif

ifneq ($(filter-out dist all $(SUPPORTED_TARGETS),$(MAKECMDGOALS)),)
$(error Invalid distribution target)
endif

dist:
	@test -n "$(strip $(DIST_TARGETS))" || \
		{ echo "No built targets found" >&2; exit 1; }
	@command -v zip >/dev/null 2>&1 || { echo "Missing zip" >&2; exit 1; }
	@for target in $(DIST_TARGETS); do \
		entry=redp2p; \
		shared=libredp2p.so; \
		case "$$target" in \
			windows/*) entry=redp2p.exe; shared=libredp2p.dll ;; \
			macos/*|ios/*|iossim/*) shared=libredp2p.dylib ;; \
		esac; \
		case "$$target" in \
			ios/*|iossim/*) entry=redp2p.app ;; \
		esac; \
		for file in "$(BIN_DIR)/$$target/$$entry" \
			"$(BIN_DIR)/$$target/libredp2p.a" \
			"$(BIN_DIR)/$$target/$$shared" src/libredp2p.h \
			src/libredp2p-js.h src/libredp2p.js; do \
			test -e "$$file" || \
				{ echo "Missing distribution artifact: $$file; run make $$target first" >&2; exit 1; }; \
		done; \
		case "$$target" in \
			windows/*) test -f "$(BIN_DIR)/$$target/libredp2p.dll.a" || \
				{ echo "Missing distribution artifact: $(BIN_DIR)/$$target/libredp2p.dll.a; run make $$target first" >&2; exit 1; } ;; \
		esac; \
	done
	@mkdir -p "$(DIST_DIR)"
	@temp=$$(mktemp -d "$(abspath $(DIST_DIR))/.redp2p-XXXXXX") || exit 1; \
	trap 'rm -rf "$$temp"' EXIT; \
	for target in $(DIST_TARGETS); do \
		entry=redp2p; \
		shared=libredp2p.so; \
		case "$$target" in \
			windows/*) entry=redp2p.exe; shared=libredp2p.dll ;; \
			macos/*|ios/*|iossim/*) shared=libredp2p.dylib ;; \
		esac; \
		case "$$target" in \
			ios/*|iossim/*) entry=redp2p.app ;; \
		esac; \
		name="redp2p-$$(printf '%s' "$$target" | tr / -).zip"; \
		mkdir "$$temp/redp2p" || exit 1; \
		cp -a "$(BIN_DIR)/$$target/$$entry" "$$temp/redp2p/" || exit 1; \
		cp "$(BIN_DIR)/$$target/libredp2p.a" "$$temp/redp2p/" || exit 1; \
		cp "$(BIN_DIR)/$$target/$$shared" "$$temp/redp2p/" || exit 1; \
		case "$$target" in \
			windows/*) cp "$(BIN_DIR)/$$target/libredp2p.dll.a" "$$temp/redp2p/" || exit 1 ;; \
		esac; \
		cp src/libredp2p.h src/libredp2p-js.h src/libredp2p.js "$$temp/redp2p/" || exit 1; \
		(cd "$$temp" && zip -0qr "$$name" redp2p) || exit 1; \
		rm -rf "$$temp/redp2p" || exit 1; \
		mv -f "$$temp/$$name" "$(DIST_DIR)/$$name" || exit 1; \
		echo "OK $(DIST_DIR)/$$name ($(KC_VERSION))"; \
	done

all $(SUPPORTED_TARGETS): dist
	@:

else

all: $(SUPPORTED_TARGETS)

define linux_target
linux/$(1):
	@$(MAKE) -s --no-print-directory build-target TARGET=linux/$(1) \
		TARGET_CC="$(2)" TARGET_CFLAGS="-fPIC" TARGET_SHARED="-shared" \
		TARGET_SYSTEM_LIBS="-pthread -ldl -lm $(if $(filter armv7 armv7hf mips mipsel mips64el,$(1)),-latomic)"
endef

$(eval $(call linux_target,x86_64,gcc))
$(eval $(call linux_target,i686,i686-linux-gnu-gcc))
$(eval $(call linux_target,aarch64,aarch64-linux-gnu-gcc))
$(eval $(call linux_target,armv7,arm-linux-gnueabi-gcc))
$(eval $(call linux_target,armv7hf,arm-linux-gnueabihf-gcc))
$(eval $(call linux_target,riscv64,riscv64-linux-gnu-gcc))
$(eval $(call linux_target,powerpc64le,powerpc64le-linux-gnu-gcc))
$(eval $(call linux_target,mips,mips-linux-gnu-gcc))
$(eval $(call linux_target,mipsel,mipsel-linux-gnu-gcc-13))
$(eval $(call linux_target,mips64el,mips64el-linux-gnuabi64-gcc))
$(eval $(call linux_target,s390x,s390x-linux-gnu-gcc))
$(eval $(call linux_target,loongarch64,loongarch64-linux-gnu-gcc))

define windows_target
windows/$(1):
	@$(MAKE) -s --no-print-directory build-target TARGET=windows/$(1) \
		TARGET_CC="$(2)" TARGET_CFLAGS="" TARGET_SHARED="" \
		TARGET_SYSTEM_LIBS="-lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -liphlpapi -lm"
endef

$(eval $(call windows_target,x86_64,x86_64-w64-mingw32-gcc))
$(eval $(call windows_target,i686,i686-w64-mingw32-gcc))

define macos_target
macos/$(1):
	@$(MAKE) -s --no-print-directory build-target TARGET=macos/$(1) \
		TARGET_CC="$(OSXCROSS_ROOT)/bin/$(2)" TARGET_AR="$(3)" \
		TARGET_CFLAGS="-fPIC" TARGET_SHARED="-dynamiclib -Wl,-install_name,@rpath/libredp2p.dylib" \
		TARGET_SYSTEM_LIBS="$(DARWIN_SYSTEM_LIBS)"
endef

$(eval $(call macos_target,x86_64,o64-clang,$(OSXCROSS_X86_64_AR)))
$(eval $(call macos_target,aarch64,oa64-clang,$(OSXCROSS_AARCH64_AR)))

define ios_target
$(1)/$(2):
	@test -d "$(5)" || { echo "redp2p: missing iOS SDK: $(5)" >&2; exit 1; }
	@$(MAKE) -s --no-print-directory build-target TARGET=$(1)/$(2) \
		TARGET_CC="$(3)" TARGET_AR="$(4)" \
		TARGET_SHARED="-dynamiclib -Wl,-install_name,@rpath/libredp2p.dylib" \
		TARGET_CFLAGS="-fPIC -isysroot $(5) $(6) -Wno-unused-command-line-argument" \
		TARGET_SDK="$(5)" TARGET_SYSTEM_LIBS="$(DARWIN_SYSTEM_LIBS)"
endef

$(eval $(call ios_target,ios,aarch64,$(OSXCROSS_IOS_AARCH64_CC),$(OSXCROSS_AARCH64_AR),$(IPHONEOS_SDK),-miphoneos-version-min=$(IOS_DEPLOYMENT_TARGET)))
$(eval $(call ios_target,iossim,aarch64,$(OSXCROSS_IOSSIM_AARCH64_CC),$(OSXCROSS_AARCH64_AR),$(IPHONESIMULATOR_SDK),-mios-simulator-version-min=$(IOS_DEPLOYMENT_TARGET)))
$(eval $(call ios_target,iossim,x86_64,$(OSXCROSS_IOSSIM_X86_64_CC),$(OSXCROSS_AARCH64_AR),$(IPHONESIMULATOR_SDK),-mios-simulator-version-min=$(IOS_DEPLOYMENT_TARGET)))

define android_target
android/$(1):
	@$(MAKE) -s --no-print-directory build-target TARGET=android/$(1) \
		TARGET_CC="$(NDK_BIN)/$(2)$(ANDROID_API)-clang" \
		TARGET_CFLAGS="-fPIC" TARGET_SHARED="-shared" \
		TARGET_SYSTEM_LIBS="-ldl -lm"
endef

$(eval $(call android_target,aarch64,aarch64-linux-android))
$(eval $(call android_target,armv7,armv7a-linux-androideabi))

$(BUILD_DIR)/dependencies.mk: manifest.json deps.cmake
	@cmake -DDEPS_METADATA=ON -P deps.cmake

include $(BUILD_DIR)/dependencies.mk

dep_path = $(DEP_PATH_lib$(1))

DEP_NAMES := $(patsubst lib%,%,$(DEP_IDS))
DEP_PATHS := $(foreach dep,$(DEP_NAMES),$(call dep_path,$(dep)))
DEP_LIB_DIR = $(BUILD_DIR)/deps/$(TARGET)
DEP_LIBS = $(foreach dep,$(DEP_NAMES),$(DEP_LIB_DIR)/lib$(dep).a)
DEP_HEADERS := $(foreach dep,$(DEP_NAMES),$(call dep_path,$(dep))/src/lib$(dep).h)
DEP_INCLUDES := $(foreach dep,$(DEP_NAMES),-I$(call dep_path,$(dep))/src)

deps:
	@cmake $(if $(filter deps,$(MAKECMDGOALS)),-DDEPS_VERBOSE=ON) -P deps.cmake

deps-build: deps
	@mkdir -p "$(DEP_LIB_DIR)"
	@case "$(TARGET)" in \
		macos/*|ios/*|iossim/*) \
			PATH="$(OSXCROSS_ROOT)/bin:$$PATH"; \
			LD_LIBRARY_PATH="$(OSXCROSS_ROOT)/lib:$${LD_LIBRARY_PATH:-}"; \
			export PATH LD_LIBRARY_PATH ;; \
	esac; \
	log=$$(mktemp) || exit 1; \
	for spec in $(foreach dep,$(DEP_NAMES),$(dep):$(call dep_path,$(dep))); do \
		name=$${spec%%:*}; path=$${spec#*:}; \
		back=$$(printf '%s\n' "$$path" | sed 's|[^/][^/]*|..|g'); \
		out="$(BUILD_DIR)/dependency-build/lib$$name"; \
		if ! $(MAKE) -s --no-print-directory -C "$$path" "$(TARGET)" \
			BUILD_DIR="$$back/$$out/build" BIN_DIR="$$back/$$out/bin" > "$$log" 2>&1; then \
			echo "redp2p: dependency lib$$name failed for $(TARGET)" >&2; \
			cat "$$log" >&2; rm -f "$$log"; exit 1; \
		fi; \
		source="$$out/bin/$(TARGET)/lib$$name.a"; \
		target="$(DEP_LIB_DIR)/lib$$name.a"; \
		test -f "$$source" || { echo "redp2p: missing dependency for $(TARGET): $$source" >&2; rm -f "$$log"; exit 1; }; \
		if ! cmp -s "$$source" "$$target"; then cp "$$source" "$$target" || { rm -f "$$log"; exit 1; }; fi; \
	done; \
	rm -f "$$log"

OUT_DIR = $(BIN_DIR)/$(TARGET)
BUILD_TARGET_DIR = $(BUILD_DIR)/$(TARGET)-$(notdir $(TARGET_CC))

check-deps: deps-build
	@command -v "$(TARGET_CC)" >/dev/null 2>&1 || { echo "redp2p: missing target compiler $(TARGET_CC)" >&2; exit 1; }
	@if [ -n "$(TARGET_AR)" ]; then \
		command -v "$(TARGET_AR)" >/dev/null 2>&1 || \
		{ echo "redp2p: missing target archiver $(TARGET_AR)" >&2; exit 1; }; \
	fi
	@for path in $(DEP_LIBS) $(DEP_HEADERS); do \
		test -f "$$path" || { echo "redp2p: missing dependency for $(TARGET): $$path" >&2; exit 1; }; \
	done

build-target: check-deps
	@echo "==> redp2p $(TARGET)"
	@case "$(TARGET)" in \
		linux/*) system=Linux ;; \
		windows/*) system=Windows ;; \
		macos/*) system=Darwin ;; \
		ios/*|iossim/*) system=iOS ;; \
		android/*) system=Android ;; \
		*) echo "Unsupported target: $(TARGET)" >&2; exit 1 ;; \
	esac; \
	extra=""; \
	case "$(TARGET)" in \
		android/*) \
			case "$(TARGET)" in \
				android/aarch64) abi=arm64-v8a ;; \
				android/armv7) abi=armeabi-v7a ;; \
			esac; \
			extra="-DCMAKE_TOOLCHAIN_FILE=$(ANDROID_HOME)/ndk/$(NDK_VERSION)/build/cmake/android.toolchain.cmake -DANDROID_ABI=$$abi -DANDROID_PLATFORM=android-21" ;; \
		ios/*|iossim/*) \
			extra="-DCMAKE_OSX_SYSROOT=$(TARGET_SDK) -DCMAKE_OSX_DEPLOYMENT_TARGET=$(IOS_DEPLOYMENT_TARGET)" ;; \
	esac; \
	case "$(TARGET)" in \
		macos/*|ios/*|iossim/*) \
			PATH="$(OSXCROSS_ROOT)/bin:$$PATH"; \
			LD_LIBRARY_PATH="$(OSXCROSS_ROOT)/lib:$${LD_LIBRARY_PATH:-}"; \
			export PATH LD_LIBRARY_PATH ;; \
	esac; \
	compiler_args="-DCMAKE_C_COMPILER=$(TARGET_CC)"; \
	if [ "$$system" = Android ]; then compiler_args=""; fi; \
	ar_args=""; \
	if [ -n "$(TARGET_AR)" ]; then ar_args="-DCMAKE_AR=$$(command -v "$(TARGET_AR)")"; fi; \
	mkdir -p "$(BUILD_TARGET_DIR)" || exit 1; \
	configure_errors="$(BUILD_TARGET_DIR)/configure.stderr"; \
	configure() { \
		cmake -S . -B "$(BUILD_TARGET_DIR)" -G Ninja -Wno-dev \
			--no-warn-unused-cli \
			-DCMAKE_BUILD_TYPE=Release -DCMAKE_SYSTEM_NAME="$$system" \
			$$compiler_args $$ar_args \
			-DCMAKE_C_FLAGS="$(TARGET_CFLAGS)" \
			-DKC_TARGET="$(TARGET)" \
			-DKC_SHARED_FLAGS="$(TARGET_SHARED)" \
			-DKC_SYSTEM_LIBS="$(TARGET_SYSTEM_LIBS)" \
			$$extra > /dev/null 2> "$$configure_errors"; \
	}; \
	configure; \
	configure_status=$$?; \
	if [ "$$configure_status" -ne 0 ]; then cat "$$configure_errors" >&2; exit "$$configure_status"; fi; \
	rm -f "$$configure_errors"; \
	build_log="$$(mktemp)"; \
	cmake --build "$(BUILD_TARGET_DIR)" 2>&1 > "$$build_log"; \
	build_status=$$?; \
	if [ "$$build_status" -ne 0 ]; then cat "$$build_log" >&2; fi; \
	rm -f "$$build_log"; \
	exit "$$build_status"
	@echo "OK redp2p $(TARGET)"

NATIVE_STATIC := $(BIN_DIR)/$(NATIVE_TARGET)/libredp2p.a
TEST_TLS_FLAGS := -Wl,--wrap=kc_tls_open
TEST_CLI := $(BUILD_DIR)/test/redp2p-cli
ifeq ($(NATIVE_PLATFORM),linux)
TEST_ENTROPY_FLAGS := -DREDP2P_TEST_ENTROPY_WRAP \
    -Wl,--wrap=fopen,--wrap=redp2p_stun_random
endif
WINE_ENTROPY_FLAGS := -DREDP2P_TEST_ENTROPY_WRAP \
    -Wl,--wrap=BCryptGenRandom,--wrap=__imp_BCryptGenRandom \
    -Wl,--wrap=redp2p_stun_random
WINE_TARGET := windows/x86_64
WINE_STATIC := $(BIN_DIR)/$(WINE_TARGET)/libredp2p.a

$(BUILD_DIR)/test/redp2p-test: src/test.c src/libredp2p.h src/protocol.h \
		src/registration.h src/index-client.h src/publication.h \
		src/rendezvous.h src/transport.h src/candidate.h src/session.h \
		src/enrollment.h src/record.h src/route.h src/connection.h src/rate.h \
		src/entropy.h src/stream.h src/wake.h src/libredp2p-js.h src/store.h src/ownership.h \
		src/management.h \
		$(NATIVE_STATIC)
	@mkdir -p "$(BUILD_DIR)/test"
	@$(CC) -std=c11 -O2 -Wall -Wextra -Werror -Isrc $(DEP_INCLUDES) \
		$(TEST_ENTROPY_FLAGS) $(TEST_TLS_FLAGS) \
		-o "$@" src/test.c \
		$(NATIVE_STATIC) -pthread -ldl -lm

$(TEST_CLI): src/redp2p.c src/test.c src/libredp2p.h $(NATIVE_STATIC)
	@mkdir -p "$(BUILD_DIR)/test"
	@$(CC) -std=c11 -O2 -Wall -Wextra -Werror -Isrc $(DEP_INCLUDES) \
		-DREDP2P_TEST_CLI_FIXTURE -DKC_REDP2P_VERSION='"$(KC_VERSION)"' \
		$(TEST_TLS_FLAGS) -o "$@" \
		src/redp2p.c src/test.c $(NATIVE_STATIC) -pthread -ldl -lm

test: $(BUILD_DIR)/test/redp2p-test $(TEST_CLI)
	@if [ -n "$(filter wine,$(MAKECMDGOALS))" ] && \
		[ -n "$(filter valgrind,$(MAKECMDGOALS))" ]; then \
		echo "Run Wine and Valgrind tests separately." >&2; exit 1; \
	fi
	@if [ -n "$(filter wine,$(MAKECMDGOALS))" ]; then \
		$(MAKE) -s --no-print-directory test-wine; \
	elif [ -n "$(filter valgrind,$(MAKECMDGOALS))" ]; then \
		if ! command -v "$(VALGRIND)" >/dev/null 2>&1; then \
			echo "Missing Valgrind runtime: $(VALGRIND)" >&2; exit 1; \
		fi; \
		log="$(BUILD_DIR)/test/valgrind.log"; \
		rm -f "$$log"; \
		REDP2P_CLI="$(CURDIR)/$(BIN_DIR)/$(NATIVE_TARGET)/$(call DIST_ENTRY,$(NATIVE_TARGET))" \
			REDP2P_TEST_CLI="$(CURDIR)/$(TEST_CLI)" \
			"$(VALGRIND)" $(VALGRIND_FLAGS) --log-file="$$log" "$(BUILD_DIR)/test/redp2p-test"; \
		status=$$?; \
		if [ "$$status" -ne 0 ]; then \
			if [ -f "$$log" ]; then cat "$$log" >&2; fi; \
			exit "$$status"; \
		fi; \
	else \
		REDP2P_CLI="$(CURDIR)/$(BIN_DIR)/$(NATIVE_TARGET)/$(call DIST_ENTRY,$(NATIVE_TARGET))" \
			REDP2P_TEST_CLI="$(CURDIR)/$(TEST_CLI)" "$(BUILD_DIR)/test/redp2p-test"; \
	fi

wine:
	@if [ -z "$(filter test,$(MAKECMDGOALS))" ]; then \
		echo "Use 'make test wine' to run tests through Wine." >&2; exit 1; \
	fi
	@:

valgrind:
	@if [ -z "$(filter test,$(MAKECMDGOALS))" ]; then \
		echo "Use 'make test valgrind' to run tests through Valgrind." >&2; exit 1; \
	fi
	@:

test-wine:
	@set -e; \
	if ! command -v "$(WINE)" >/dev/null 2>&1; then \
		echo "Missing Wine runtime: $(WINE)" >&2; exit 1; \
	fi; \
	if ! command -v "$(WINE_X86_64_CC)" >/dev/null 2>&1; then \
		echo "Missing Windows cross-compiler" >&2; exit 1; \
	fi; \
	for file in "$(CURDIR)/$(WINE_STATIC)" "$(CURDIR)/$(BIN_DIR)/$(WINE_TARGET)/redp2p.exe"; do \
		test -f "$$file" || \
			{ echo "Missing Windows artifact: $$file; run make $(WINE_TARGET) first" >&2; exit 1; }; \
	done; \
	if [ -z '$(WINE_BIN_PATH)' ] || [ -z '$(WINE_CLI_PATH)' ] || \
		[ -z '$(WINE_GCC_LIB_PATH)' ]; then \
		echo "Missing winepath or MinGW runtime for $(WINE)" >&2; exit 1; \
	fi; \
	mkdir -p "$(BUILD_DIR)/test-wine"; \
	out="$(BUILD_DIR)/test-wine/redp2p-test.exe"; \
	tmp="$(BUILD_DIR)/test-wine/redp2p-test.tmp.exe"; \
	rm -f "$$tmp"; \
	"$(WINE_X86_64_CC)" -std=c11 -O2 -Wall -Wextra -Werror -Isrc $(DEP_INCLUDES) \
		$(WINE_ENTROPY_FLAGS) $(TEST_TLS_FLAGS) \
		-o "$$tmp" src/test.c "$(CURDIR)/$(WINE_STATIC)" \
		-lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -liphlpapi -lm; \
	mv -f "$$tmp" "$$out"; \
	fixture="$(BUILD_DIR)/test-wine/redp2p-cli.exe"; \
	"$(WINE_X86_64_CC)" -std=c11 -O2 -Wall -Wextra -Werror -Isrc $(DEP_INCLUDES) \
		-DREDP2P_TEST_CLI_FIXTURE -DKC_REDP2P_VERSION='"$(KC_VERSION)"' \
		$(TEST_TLS_FLAGS) -o "$$fixture" \
		src/redp2p.c src/test.c "$(CURDIR)/$(WINE_STATIC)" \
		-lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -liphlpapi -lm; \
	export WINEPATH='$(WINE_BIN_PATH);$(WINE_GCC_LIB_PATH)' WINEDEBUG=-all EGL_LOG_LEVEL=fatal; \
	REDP2P_TEST_CLI="$$(winepath -w "$(CURDIR)/$$fixture")"; \
	test -n "$$REDP2P_TEST_CLI" || \
		{ echo "Missing Wine CLI fixture path" >&2; exit 1; }; \
	export REDP2P_TEST_CLI; \
	export REDP2P_CLI='$(WINE_CLI_PATH)'; \
	"$(WINE)" "$$out"

clean:
	@rm -rf "$(BIN_DIR)" "$(BUILD_DIR)"
	@echo "OK clean"

endif
