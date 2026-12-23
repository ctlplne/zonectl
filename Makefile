export GOCACHE := $(CURDIR)/build/cache
.PHONY: console test check lab-bin lab clean-lab
console:
	npm --prefix web run build
test: console
	go test ./...
check: test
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

.PHONY: chart
chart:
	python3 -B packaging/helm/package.py
