.PHONY: kind-deploy
kind-deploy:
	@test -n "$(KIND_CLUSTER_NAME)" || { echo "Usage: make kind-deploy KIND_CLUSTER_NAME=<name>" >&2; exit 1; }
	docker build -t tcp-packet-stats:local .
	kind load docker-image tcp-packet-stats:local --name "$(KIND_CLUSTER_NAME)"
	kubectl --context "kind-$(KIND_CLUSTER_NAME)" apply -f deploy/daemonset.yaml