# Generated with the help of Gemini (ISA Project Gem)
VENV_DIR = .venv
PYTHON = $(VENV_DIR)/bin/python
PIP = $(VENV_DIR)/bin/pip

.PHONY: all NixDevShellName clean test

all: isa-dnsproxy

NixDevShellName:
	@echo python

$(VENV_DIR)/bin/activate: requirements.txt
	python3 -m venv $(VENV_DIR)
	$(PIP) install --no-cache-dir -r requirements.txt
	touch $(VENV_DIR)/bin/activate

isa-dnsproxy: $(VENV_DIR)/bin/activate
	@echo '#!/bin/sh' > isa-dnsproxy
	@echo 'exec $(PYTHON) -m src.main "$$@"' >> isa-dnsproxy
	@chmod +x isa-dnsproxy

test: $(VENV_DIR)/bin/activate
	$(PYTHON) -m pytest

clean:
	rm -rf $(VENV_DIR) isa-dnsproxy __pycache__ .pytest_cache