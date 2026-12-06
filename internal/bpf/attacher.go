package bpf

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

type Flow struct {
	Source      netip.Addr
	Destination netip.Addr
	SourcePort  uint16
	DestPort    uint16
	Protocol    uint8
	Direction   string
	Bytes       uint64
	Packets     uint64
}

type tcxLinks struct {
	ingress link.Link
	egress  link.Link
}

type TCX struct {
	objects tcpstatsObjects
	links   map[int]tcxLinks
}

func NewTCX() (*TCX, error) {
	tcx := &TCX{links: make(map[int]tcxLinks)}
	if err := loadTcpstatsObjects(&tcx.objects, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}
	return tcx, nil
}

func (t *TCX) Attach(ifindex int) error {
	if ifindex <= 0 {
		return fmt.Errorf("invalid interface index %d", ifindex)
	}
	if _, ok := t.links[ifindex]; ok {
		return nil
	}

	ingress, err := link.AttachTCX(link.TCXOptions{
		Interface: ifindex,
		Program:   t.objects.TcxIngress,
		Attach:    ebpf.AttachTCXIngress,
		Anchor:    link.Head(),
	})
	if err != nil {
		return fmt.Errorf("attach TCX ingress to interface %d: %w", ifindex, err)
	}

	egress, err := link.AttachTCX(link.TCXOptions{
		Interface: ifindex,
		Program:   t.objects.TcxEgress,
		Attach:    ebpf.AttachTCXEgress,
		Anchor:    link.Head(),
	})
	if err != nil {
		return errors.Join(
			fmt.Errorf("attach TCX egress to interface %d: %w", ifindex, err),
			ingress.Close(),
		)
	}

	t.links[ifindex] = tcxLinks{ingress: ingress, egress: egress}
	return nil
}

func (t *TCX) Detach(ifindex int) error {
	links, ok := t.links[ifindex]
	if !ok {
		return nil
	}
	delete(t.links, ifindex)

	return errors.Join(links.ingress.Close(), links.egress.Close())
}

func (t *TCX) ReadFlows() ([]Flow, error) {
	cpuCount, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("get possible CPU count: %w", err)
	}

	iterator := t.objects.Flows.Iterate()
	var key tcpstatsFlowKey
	values := make([]tcpstatsFlowVal, cpuCount)
	flows := make([]Flow, 0)

	for iterator.Next(&key, &values) {
		var bytes, packets uint64
		for _, value := range values {
			bytes += value.Bytes
			packets += value.Packets
		}

		var source, destination [16]byte
		copy(source[:], key.Src[:])
		copy(destination[:], key.Dst[:])

		direction := "unknown"
		switch key.Dir {
		case 0:
			direction = "ingress"
		case 1:
			direction = "egress"
		}

		flows = append(flows, Flow{
			Source:      netip.AddrFrom16(source).Unmap(),
			Destination: netip.AddrFrom16(destination).Unmap(),
			SourcePort:  key.Sport,
			DestPort:    key.Dport,
			Protocol:    key.Proto,
			Direction:   direction,
			Bytes:       bytes,
			Packets:     packets,
		})
	}
	if err := iterator.Err(); err != nil {
		return nil, fmt.Errorf("iterate flow map: %w", err)
	}

	return flows, nil
}

func (t *TCX) Close() error {
	var err error
	for ifindex := range t.links {
		err = errors.Join(err, t.Detach(ifindex))
	}
	return errors.Join(err, t.objects.Close())
}
