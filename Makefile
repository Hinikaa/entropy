CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic
DEPFLAGS  = -MMD -MP
PREFIX   ?= /usr/local
BINDIR    = $(PREFIX)/bin

TARGET    = entropy
TEST_BIN  = test_entropy
OBJS      = entropy.o
TEST_OBJS = tests/test_unit.o
DEPS      = $(OBJS:.o=.d) $(TEST_OBJS:.o=.d)

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^

%.o: %.cpp
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -c -o $@ $<

$(TEST_BIN): $(TEST_OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^

test: $(TARGET) $(TEST_BIN)
	./$(TEST_BIN)
	./test.sh

install: $(TARGET)
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 $(TARGET) $(DESTDIR)$(BINDIR)/$(TARGET)

clean:
	rm -f $(TARGET) $(TEST_BIN) $(OBJS) $(TEST_OBJS) $(DEPS)

-include $(DEPS)

.PHONY: all test install clean
