package enforcer

// The kernel programs are compiled from ../bpf/enforcer.bpf.c with clang and
// committed (enforcer_bpfel.go and enforcer_bpfel.o), so `go build` needs no
// C compiler. Rebuild them after changing the C source with:
//
//	go generate ./...
//
//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -mcpu=v3" -target bpfel -type event -type path_key -type net_key -type rule_value -type grant_key -type grant_value -type member -type breaker_slot enforcer ../bpf/enforcer.bpf.c -- -I../bpf
