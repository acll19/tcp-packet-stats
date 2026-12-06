package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/acll19/tcp-packet-stats/internal/bpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	flowLogInterval  = 5 * time.Second
	vethScanInterval = 30 * time.Second
	linkUpdateBuffer = 4096
)

type Agent struct {
	ifname    string
	inCluster bool
	tcx       *bpf.TCX
	cancel    context.CancelFunc
	done      chan struct{}
}

func NewAgent(ifname string, inCluster bool) *Agent {
	return &Agent{ifname: ifname, inCluster: inCluster}
}

func (a *Agent) Start() error {
	if a.tcx != nil {
		return errors.New("agent is already started")
	}
	if a.inCluster == (a.ifname != "") {
		return errors.New("specify either -ifname or -inCluster=true")
	}

	tcx, err := bpf.NewTCX()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	attached := make(map[int]string)
	var updates <-chan netlink.LinkUpdate

	if a.inCluster {
		linkUpdates := make(chan netlink.LinkUpdate, linkUpdateBuffer)
		if err := netlink.LinkSubscribeWithOptions(
			linkUpdates,
			ctx.Done(),
			netlink.LinkSubscribeOptions{},
		); err != nil {
			cancel()
			return errors.Join(fmt.Errorf("subscribe to link updates: %w", err), tcx.Close())
		}
		updates = linkUpdates
		if err := reconcileVeths(tcx, attached); err != nil {
			log.Printf("initial host veth scan: %v", err)
		}
	} else {
		iface, err := netlink.LinkByName(a.ifname)
		if err != nil {
			cancel()
			return errors.Join(fmt.Errorf("find interface %q: %w", a.ifname, err), tcx.Close())
		}
		ifindex := iface.Attrs().Index
		if err := tcx.Attach(ifindex); err != nil {
			cancel()
			return errors.Join(fmt.Errorf("attach to interface %q: %w", a.ifname, err), tcx.Close())
		}
		attached[ifindex] = a.ifname
		log.Printf("attached to interface %s (index %d)", a.ifname, ifindex)
	}

	a.tcx = tcx
	a.cancel = cancel
	a.done = make(chan struct{})
	go a.run(ctx, tcx, attached, updates)
	return nil
}

func (a *Agent) Stop() error {
	if a.tcx == nil {
		return nil
	}

	a.cancel()
	<-a.done
	err := a.tcx.Close()
	a.tcx = nil
	a.cancel = nil
	a.done = nil
	return err
}

func (a *Agent) run(
	ctx context.Context,
	tcx *bpf.TCX,
	attached map[int]string,
	updates <-chan netlink.LinkUpdate,
) {
	defer close(a.done)
	logSnapshot(tcx)

	flowTicker := time.NewTicker(flowLogInterval)
	defer flowTicker.Stop()

	var scanTicker *time.Ticker
	var scanC <-chan time.Time
	if a.inCluster {
		scanTicker = time.NewTicker(vethScanInterval)
		scanC = scanTicker.C
		defer scanTicker.Stop()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case update, ok := <-updates:
			if !ok {
				log.Printf("link update stream closed; relying on periodic veth scans")
				updates = nil
				continue
			}
			if err := handleLinkUpdate(tcx, attached, update); err != nil {
				log.Printf("handle link update: %v", err)
			}
		case <-flowTicker.C:
			logSnapshot(tcx)
		case <-scanC:
			if err := reconcileVeths(tcx, attached); err != nil {
				log.Printf("rescan host veths: %v", err)
			}
		}
	}
}

func handleLinkUpdate(tcx *bpf.TCX, attached map[int]string, update netlink.LinkUpdate) error {
	ifindex := int(update.Index)
	if update.Header.Type == unix.RTM_DELLINK {
		if err := tcx.Detach(ifindex); err != nil {
			return fmt.Errorf("detach from removed interface %d: %w", ifindex, err)
		}
		if name, ok := attached[ifindex]; ok {
			log.Printf("detached from removed interface %s (index %d)", name, ifindex)
			delete(attached, ifindex)
		}
		return nil
	}
	if update.Header.Type != unix.RTM_NEWLINK {
		return nil
	}

	iface, err := netlink.LinkByIndex(ifindex)
	if err != nil {
		return fmt.Errorf("look up interface %d: %w", ifindex, err)
	}
	if iface.Type() != "veth" {
		if name, ok := attached[ifindex]; ok {
			if err := tcx.Detach(ifindex); err != nil {
				return fmt.Errorf("detach from non-veth interface %s: %w", name, err)
			}
			delete(attached, ifindex)
		}
		return nil
	}

	name := iface.Attrs().Name
	if _, ok := attached[ifindex]; ok {
		return nil
	}
	if err := tcx.Attach(ifindex); err != nil {
		return fmt.Errorf("attach to veth %s (index %d): %w", name, ifindex, err)
	}
	attached[ifindex] = name
	log.Printf("attached to new veth %s (index %d)", name, ifindex)
	return nil
}

func reconcileVeths(tcx *bpf.TCX, attached map[int]string) error {
	interfaces, err := netlink.LinkList()
	if err != nil {
		return fmt.Errorf("list host interfaces: %w", err)
	}

	present := make(map[int]string)
	var errs []error
	for _, iface := range interfaces {
		if iface.Type() != "veth" {
			continue
		}
		ifindex := iface.Attrs().Index
		name := iface.Attrs().Name
		present[ifindex] = name
		if _, ok := attached[ifindex]; ok {
			continue
		}
		if err := tcx.Attach(ifindex); err != nil {
			errs = append(errs, fmt.Errorf("attach to veth %s (index %d): %w", name, ifindex, err))
			continue
		}
		attached[ifindex] = name
		log.Printf("attached to veth %s (index %d)", name, ifindex)
	}

	for ifindex, name := range attached {
		if _, ok := present[ifindex]; ok {
			continue
		}
		if err := tcx.Detach(ifindex); err != nil {
			errs = append(errs, fmt.Errorf("detach from removed veth %s (index %d): %w", name, ifindex, err))
		}
		delete(attached, ifindex)
		log.Printf("detached from removed veth %s (index %d)", name, ifindex)
	}

	return errors.Join(errs...)
}

func logSnapshot(tcx *bpf.TCX) {
	flows, err := tcx.ReadFlows()
	if err != nil {
		log.Printf("read eBPF flow map: %v", err)
		return
	}

	for _, flow := range flows {
		log.Printf(
			"flow direction=%s src=%s:%d dst=%s:%d protocol=%d bytes=%d packets=%d",
			flow.Direction,
			flow.Source,
			flow.SourcePort,
			flow.Destination,
			flow.DestPort,
			flow.Protocol,
			flow.Bytes,
			flow.Packets,
		)
	}
}
