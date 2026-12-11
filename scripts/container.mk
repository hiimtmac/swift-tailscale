# `make docker TARGET='...'`: the same make targets inside the official Swift
# image (scripts/container.py), so only Docker is needed on the host. Expects
# CORE and PYTHON from the including Makefile; packages that need Node set
# CONTAINER_PACKAGES.
CONTAINER_PACKAGES ?=
TARGET ?= test

.PHONY: docker
docker: ## Run make TARGET='test FILTER=...' inside the official Swift image (only Docker on the host)
	$(PYTHON) $(CORE)/scripts/container.py --package-path "$(CURDIR)" --packages "$(CONTAINER_PACKAGES)" $(TARGET)
