package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/acll19/tcp-packet-stats/internal/agent"
)

func main() {
	ifname := flag.String("ifname", "", "attach to only this interface")
	inCluster := flag.Bool("inCluster", false, "watch and attach to all host veth interfaces")
	flag.Parse()

	statsAgent := agent.NewAgent(*ifname, *inCluster)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := statsAgent.Start(); err != nil {
		log.Fatal(err)
	}

	<-ctx.Done()

	if err := statsAgent.Stop(); err != nil {
		log.Printf("stop agent: %v", err)
	}
}
