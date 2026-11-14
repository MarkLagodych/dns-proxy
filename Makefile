# Generated with the help of Gemini (ISA Project Gem),
# result reviewed and corrected

VENV_DIR = .venv
ACTIVATE = $(VENV_DIR)/bin/activate
PYTHON = $(VENV_DIR)/bin/python
PIP = $(VENV_DIR)/bin/pip

.PHONY: all NixDevShellName clean test

all: isa-dnsproxy

NixDevShellName:
	@echo python

$(ACTIVATE): requirements.txt
	python3 -m venv $(VENV_DIR)
	$(PIP) install --no-cache-dir -r requirements.txt
	touch $(ACTIVATE)

isa-dnsproxy: $(ACTIVATE)
	@echo '#!/usr/bin/env bash' > isa-dnsproxy
	@echo 'source $(ACTIVATE)' >> isa-dnsproxy
	@echo 'exec $(PYTHON) -m src.main "$$@"' >> isa-dnsproxy
	@chmod +x isa-dnsproxy

test: $(ACTIVATE)
	$(PYTHON) -m pytest

clean:
	rm -rf $(VENV_DIR) isa-dnsproxy __pycache__ .pytest_cache