# Build and run the C++ ergonomic-layer tests against the prebuilt core library.
CXX     ?= g++
CXXFLAGS ?= -O2 -Wall -Wextra -std=c++17 -I../include
LDFLAGS ?= -L../lib -lvouch_core_uniffi

test_agent: test_agent.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_agent.cpp -o test_agent $(LDFLAGS)

test_robotics: test_robotics.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_robotics.cpp -o test_robotics $(LDFLAGS)

test_help: test_help.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_help.cpp -o test_help $(LDFLAGS)

test_robotics_names: test_robotics_names.cpp ../include/vouch.hpp
	$(CXX) $(CXXFLAGS) test_robotics_names.cpp -o test_robotics_names $(LDFLAGS)

run: test_agent test_robotics test_help test_robotics_names
	LD_LIBRARY_PATH=../lib ./test_agent
	LD_LIBRARY_PATH=../lib ./test_help
	LD_LIBRARY_PATH=../lib ./test_robotics
	LD_LIBRARY_PATH=../lib ./test_robotics_names

clean:
	rm -f test_agent test_robotics test_help test_robotics_names

.PHONY: run clean
