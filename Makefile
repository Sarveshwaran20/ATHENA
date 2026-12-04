PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.PHONY: help start start-core stop status test test-broker test-honeypot test-backend

help:
	@./run_athena.sh help

start:
	@./run_athena.sh start all

start-core:
	@./run_athena.sh start core

stop:
	@./run_athena.sh stop

status:
	@./run_athena.sh status

test-broker:
	$(PYTHON) -m pytest broker/test_broker.py -v

test-honeypot:
	$(PYTHON) -m pytest honeypot/tests honeypot/test_honeypot.py -v

test-backend:
	$(PYTHON) backend/project/manage.py test guard -v 2

test: test-broker test-honeypot test-backend
