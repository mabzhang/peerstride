GO ?= go
GOFLAGS_RELEASE := -trimpath -buildvcs=false -ldflags '-s -w'

.PHONY: build check clean

build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build $(GOFLAGS_RELEASE) -o bin/zxvpn-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build $(GOFLAGS_RELEASE) -o bin/zxvpn-linux-arm64 .

check:
	$(GO) test -race ./...
	$(GO) vet ./...
	bash -n install.sh
	bash -n reset-admin.sh
	sh -n deploy/firewall
	python3 -c 'import ast, pathlib; ast.parse(pathlib.Path("deploy/prepare.py").read_text())'
	node --check ui/app.js

clean:
	rm -rf bin
