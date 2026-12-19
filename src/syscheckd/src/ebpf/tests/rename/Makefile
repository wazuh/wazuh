# Rename staging and planning test for the container FIM consumers (#42607).
#
# Standalone, like tests/txn/, tests/alert/, tests/settle/ and tests/unlink/,
# and among the cheapest: container_event_staging.hpp and
# container_reconcile_plan.hpp are header-only, so this needs nothing built and
# links nothing but the C++ runtime. Pid liveness is injected, so it spawns no
# processes either.
#
#   make check   -> builds and runs it
#   make clean

CXX      ?= c++
CXXFLAGS ?= -std=c++17 -O1 -Wall -Wextra -Wshadow -pthread

INCLUDES := -I../../include

container_rename_test: container_rename_test.cpp ../../include/container_event_staging.hpp ../../include/container_reconcile_plan.hpp
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ container_rename_test.cpp

check: container_rename_test
	./container_rename_test

clean:
	rm -f container_rename_test

.PHONY: check clean
