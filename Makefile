PY ?= python3

.PHONY: help lint test syntax check-schemas install bootstrap site verify rollback

help:
	@echo "Targets: install lint test syntax bootstrap site verify rollback"

install:
	python3 -m venv .venv
	. .venv/bin/activate && pip install -r requirements-controller.txt
	. .venv/bin/activate && ansible-galaxy collection install -r requirements.yml

lint:
	yamllint .
	-ansible-lint
	bash -n scripts/*.sh && echo "bash -n: OK"
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck scripts/*.sh; else echo "shellcheck not installed; skipped"; fi

test:
	$(PY) -m pytest tests/unit -q

syntax:
	@if command -v ansible-playbook >/dev/null 2>&1; then \
		for pb in playbooks/*.yml; do \
			ansible-playbook -i inventory/hosts.example.yml --syntax-check "$$pb"; \
		done; \
	else echo "ansible-playbook not installed; skipped"; fi

check-schemas:
	$(PY) -m pytest tests/unit -q -k "schema or preset or invariant"

bootstrap:
	ansible-playbook -i inventory/hosts.yml playbooks/site.yml --tags bootstrap

site:
	ansible-playbook -i inventory/hosts.yml playbooks/site.yml

verify:
	ansible-playbook -i inventory/hosts.yml playbooks/verify.yml

rollback:
	ansible-playbook -i inventory/hosts.yml playbooks/rollback.yml
