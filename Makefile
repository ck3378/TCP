CXX = g++
CXXFLAGS = -std=c++11 -Wall -Wextra -O2

all: sender receiver

sender: sender.cpp tcp.h
	$(CXX) $(CXXFLAGS) -o sender sender.cpp

receiver: receiver.cpp tcp.h
	$(CXX) $(CXXFLAGS) -o receiver receiver.cpp

clean:
	rm -f sender receiver

.PHONY: all clean
