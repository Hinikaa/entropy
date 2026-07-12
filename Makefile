CXX ?= g++
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra

entropy: entropy.cpp
	$(CXX) $(CXXFLAGS) -o entropy entropy.cpp

test: entropy
	./test.sh

clean:
	rm -f entropy

.PHONY: test clean
