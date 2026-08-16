# 5G Security Micro Cloud Testbed — task runner
.DEFAULT_GOAL := help
SHELL := /bin/bash

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

infra-up: ## Provision VMs with Terraform
	cd infra/terraform && terraform init && terraform apply -auto-approve

infra-down: ## Destroy provisioned VMs
	cd infra/terraform && terraform destroy -auto-approve

configure: ## Run Ansible to build the micro cloud + 5G core
	cd infra/ansible && ansible-playbook -i inventory.ini site.yml

demo: ## Run the harness against the mock target (no infra needed)
	cd harness && python -m core.runner --target mock --suite baseline --report out/report.html

test-full: ## Run the full suite against the deployed core (set TARGET=ip)
	cd harness && python -m core.runner --target $(TARGET) --suite full --report out/report.html

lint: ## Lint IaC + Python
	cd infra/terraform && terraform fmt -check -recursive || true
	cd harness && python -m pyflakes core testcases || true

clean: ## Remove generated artifacts
	rm -rf harness/out

.PHONY: help infra-up infra-down configure demo test-full lint clean
