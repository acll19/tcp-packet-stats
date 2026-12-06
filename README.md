# tcp-packet-stats

`tcp-packet-stats` is a Linux eBPF agent that tracks packet and byte counts by
network flow. It attaches TCX programs to an interface's ingress and egress
hooks and logs flow snapshots every five seconds.

The flow key contains source and destination IP addresses, ports, IP protocol,
and direction. IPv4 addresses are represented as IPv4-mapped IPv6 addresses.
The map is shared by all attached interfaces, so counters aggregate matching
flows across those interfaces.

The TCX programs are attached at the head of the TCX chain and return
`TCX_NEXT`, allowing subsequent TCX programs to run as well.

## Requirements

- Linux with kernel support for TCX (Linux 6.6 or newer)
- Go (version declared in `go.mod`)
- `CAP_BPF` and `CAP_NET_ADMIN` privileges, or root; the Kubernetes example
  uses a privileged container
- For the kind deployment: Docker, kind, kubectl, and a running kind cluster
  with Cilium installed

## Run on one interface

Build and run the agent with the name of an interface visible in its network
namespace:

```sh
go build -o tcp-packet-stats .
sudo ./tcp-packet-stats -ifname=eth0
```

Replace `eth0` with the interface to monitor. Press Ctrl+C to detach the
programs and exit.

## Run on a KinD cluster

In cluster mode, the agent scans host-visible interfaces and attaches to
veths. It watches for link changes, attaches to newly created veths, detaches
from deleted ones, and rescans every 30 seconds in case a link event was
missed.

Build the image, load it into the selected kind cluster, and deploy the
DaemonSet:

```sh
export KIND_CLUSTER_NAME=kind
make kind-deploy KIND_CLUSTER_NAME="$KIND_CLUSTER_NAME"
```

Set `KIND_CLUSTER_NAME` to the name of your kind cluster.

Follow the agent logs:

```sh
kubectl --context "kind-$KIND_CLUSTER_NAME" \
  -n kube-system logs -l app.kubernetes.io/name=tcp-packet-stats -f
```

Remove the DaemonSet when finished:

```sh
kubectl --context "kind-$KIND_CLUSTER_NAME" \
  -n kube-system delete -f deploy/daemonset.yaml
```

The manifest uses `hostNetwork` and `privileged: true` so the agent can see
host interfaces and attach eBPF programs. Review these permissions before
deploying outside a local test cluster.

## IP protocol number reference

The `protocol` value in flow logs is the decimal IP protocol number:

| Number | Protocol |
| ---: | --- |
| 1 | ICMP |
| 6 | TCP |
| 17 | UDP |
| 58 | ICMPv6 |
| 132 | SCTP |

See the [IANA Protocol Numbers registry](https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml)
for the complete list. IPv6 extension headers are not currently traversed, so
the logged number may identify an extension header rather than the transport
protocol.

## Notes and limitations

- `-ifname` and `-inCluster=true` are mutually exclusive; specify exactly one.
- In cluster mode, all veth interfaces visible in the host network namespace
  are considered, not just interfaces belonging to a particular CNI or pod.
- The flow map is an LRU map with a maximum of 65,536 entries; under pressure,
  older flow entries may be evicted.
- `go generate ./...` regenerates the BPF objects. The generated kernel type
  definitions in `bpf/vmlinux.h` are checked into the repository.
