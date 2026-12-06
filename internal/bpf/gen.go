package bpf

//go:generate go tool bpf2go -tags linux tcpstats ../../bpf/tcpstats.c
