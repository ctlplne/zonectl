export GOCACHE := $(CURDIR)/build/cache
.PHONY: console test check lab-bin lab clean-lab
console:
	npm --prefix web run build
test: console
	go test ./...
check: test no-host-dns license-tags
	go vet ./...
	go test -race ./...
	go build -trimpath -o build/zonectl ./cmd/zonectl
lab-bin: console
	CGO_ENABLED=0 GOOS=linux go build -trimpath -o build/zonectl-linux ./cmd/zonectl
lab: lab-bin
	./lab/run
clean-lab:
	./lab/run clean
ifneq ($(wildcard qualification/readiness.py),)
.PHONY: readiness
readiness: lab-bin
	python3 -B -m unittest discover -s qualification
	python3 -B qualification/readiness.py
endif

.PHONY: tenant-test-bin
tenant-test-bin: console
	CGO_ENABLED=0 GOOS=linux go test -c -tags lab -trimpath -o build/tenants.test ./cmd/zonectl

.PHONY: proof
proof:
	go build -trimpath -o build/zoneproof ./cmd/zoneproof
	CGO_ENABLED=0 GOOS=linux go build -trimpath -o build/zoneproof-linux ./cmd/zoneproof

.PHONY: bundle deb
bundle: lab-bin proof
	python3 -B packaging/bundle.py
deb: bundle
	./packaging/deb
.PHONY: image
image: bundle
	./packaging/image

.PHONY: offline
offline: image deb chart
	./packaging/offline

.PHONY: chart
chart:
	python3 -B packaging/helm/package.py

# DNS and DHCP test servers belong in the lab or in memory, never on this host.
# The only TCP listener allowed here is the management API on its own port.
# Each Go file names the license of the tree it sits in, as LICENSE says.
.PHONY: license-tags
license-tags:
	python3 -B packaging/licenses.py .
.PHONY: no-host-dns
no-host-dns:
	@! grep -rnE 'ListenPacket|dns\.ListenAndServe|dns\.Server\{[^}]*(Addr|PacketConn)|net\.Listen\("(tcp|udp)' --include='*.go' cmd internal lab terraform | grep -v 'net\.Listen("tcp", endpoint)'

# Needs initdb, pg_ctl, psql and tofu on this host, and port 8771 on loopback. PostgreSQL uses a private Unix
# socket. No DNS or DHCP service starts.
.PHONY: db-test
db-test: console no-host-dns
	go test -race -timeout 40m -tags db -run 'Cancel|DeviceCheckAnd|FreezeAnd|ScheduledRetirement|RestoredDatabase|WebhookSurvives|ValidationValues|MetricsFrom|OpenTofu|HeadsAnd|DomainsFrom|OrganizationSignIn|ProviderCannot|SiteWorkers|WorkerLogin|MoveBetween|SightingsInform|SiteWatch|BulkIs|DualStackDevice|Network|Renumber|Record|Key|Explain' ./cmd/zonectl

# Control-plane load on real PostgreSQL. Takes about three minutes.
.PHONY: scale-test
scale-test: console no-host-dns
	go test -count=1 -tags db -run ScaleControlPlane -v -timeout 20m ./cmd/zonectl
