.DEFAULT_GOAL := test

SHELL := /bin/bash

GO111MODULE := on

GOPKG := github.com/veraison/cmw

include mk/lint.mk
include mk/cover.mk

ifeq ($(MAKECMDGOALS),test)
GOTEST_ARGS ?= -v -race $(GOPKG)
endif

.PHONY: test
test: ; go test $(GOTEST_ARGS)

presubmit:
	@echo
	@echo ">>> Check that the coverage figures are above the thresholds in .testcoverage.yml"
	@echo
	$(MAKE) coverage
	@echo
	@echo ">>> Fix any lint error"
	@echo
	$(MAKE) lint

.PHONY: help
help:
	@echo "Available targets:"
	@echo "  * test:       run unit tests for $(GOPKG)"
	@echo "  * coverage:   check that unit test coverage is above the thresholds in .testcoverage.yml"
	@echo "  * lint:       lint sources using .golangci.yml"
	@echo "  * presubmit:  check you are ready to push your local branch to remote"
	@echo "  * help:       print this menu"
