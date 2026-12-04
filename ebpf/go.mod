module github.com/vouch-protocol/vouch/ebpf

go 1.24.0

require (
	github.com/cilium/ebpf v0.21.0
	golang.org/x/sys v0.37.0
)

tool github.com/cilium/ebpf/cmd/bpf2go
