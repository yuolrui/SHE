CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -D_GNU_SOURCE -std=c11
DEPFLAGS = -MMD -MP
LDFLAGS ?= -lz -lssl -lcrypto
INCLUDES = -Isrc -Isrc/core -Isrc/event -Isrc/net -Isrc/http -Isrc/security -Isrc/modules

TARGET = she
COMPAT_TARGET = c_lighttpd
BUILD_DIR = build

# Source files grouped by SHE architectural subsystems
CORE_SRCS     = src/core/she_buffer.c src/core/she_chunkqueue.c src/core/she_connection.c src/core/she_server.c src/core/she_config.c
EVENT_SRCS    = src/event/she_fdevent.c
NET_SRCS      = src/net/she_net.c
HTTP_SRCS     = src/http/she_http_parser.c src/http/she_mime.c
SECURITY_SRCS = src/security/she_security.c
MODULE_SRCS   = $(sort $(wildcard src/modules/*.c))
MAIN_SRC      = src/main.c
TEST_SRC      = tests/she_unit_tests.c
TEST_BIN      = $(BUILD_DIR)/she_tests
ASAN_BIN      = $(BUILD_DIR)/she_tests_asan

SRCS = $(CORE_SRCS) $(EVENT_SRCS) $(NET_SRCS) $(HTTP_SRCS) $(SECURITY_SRCS) $(MODULE_SRCS) $(MAIN_SRC)
LIB_SRCS = $(CORE_SRCS) $(EVENT_SRCS) $(NET_SRCS) $(HTTP_SRCS) $(SECURITY_SRCS) $(MODULE_SRCS)
OBJS = $(patsubst src/%.c, $(BUILD_DIR)/%.o, $(SRCS))
LIB_OBJS = $(patsubst src/%.c, $(BUILD_DIR)/%.o, $(LIB_SRCS))
DEPS = $(OBJS:.o=.d)

.PHONY: all clean run test asan e2e

all: $(TARGET) $(COMPAT_TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(OBJS) $(LDFLAGS)
	@chmod +x $(TARGET)
	@echo "Build complete: $(TARGET) (SHE - Secure HTTP Engine)"

$(COMPAT_TARGET): $(TARGET)
	@ln -sf $(TARGET) $(COMPAT_TARGET)
	@echo "Created compatibility symlink: $(COMPAT_TARGET) -> $(TARGET)"

$(BUILD_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(DEPFLAGS) $(INCLUDES) -c $< -o $@

-include $(DEPS)

clean:
	rm -rf $(BUILD_DIR) $(TARGET) $(COMPAT_TARGET)
	@echo "Cleaned build artifacts."

run: $(TARGET)
	./$(TARGET) -p 8899 -d ./www -v

$(TEST_BIN): $(LIB_OBJS) $(TEST_SRC)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(LIB_OBJS) $(TEST_SRC) $(LDFLAGS)

test: $(TARGET) $(TEST_BIN)
	./$(TEST_BIN)
	./$(TARGET) -h >/dev/null

asan: $(LIB_SRCS) $(TEST_SRC)
	@mkdir -p $(BUILD_DIR)
	$(CC) -Wall -Wextra -g -O1 -fsanitize=address,undefined -D_GNU_SOURCE -std=c11 $(INCLUDES) -o $(ASAN_BIN) $(LIB_SRCS) $(TEST_SRC) $(LDFLAGS)
	ASAN_OPTIONS=detect_leaks=1 ./$(ASAN_BIN)

e2e: $(TARGET)
	python3 tests/e2e_test.py


