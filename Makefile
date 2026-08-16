.PHONY: install dev api build smoke test lint format docker-build docker-up clean ui-install ui-dev ui-build ui-audit demo-dry-run demo-build demo-run demo-load demo-clean runner-build runner-test runner-clean

install:
	python -m pip install --upgrade pip
	python -m pip install -e .

dev:
	python -m pip install -e .[dev]

api:
	python -m uvicorn apps.api.main:app --reload --host 127.0.0.1 --port 8000

build:
	python -m build

smoke:
	python scripts/smoke_tests.py

test:
	python -m pytest -q

lint:
	python -m ruff check .

format:
	python -m black .

docker-build:
	docker build -t cancer:local .

docker-up:
	docker compose up --build

clean:
	python -c "from pathlib import Path; import shutil; [shutil.rmtree(path, ignore_errors=True) for path in [Path('.pytest_cache'), Path('build'), Path('dist')]]; [shutil.rmtree(path, ignore_errors=True) for path in Path('.').glob('*.egg-info')]"

ui-install:
	cd apps/web/cancer-ui && npm install

ui-dev:
	cd apps/web/cancer-ui && npm run dev

ui-build:
	cd apps/web/cancer-ui && npm run check:no-tanstack && npm run build

ui-audit:
	cd apps/web/cancer-ui && npm run audit

demo-dry-run:
	python examples/demo-workflow/run_demo.py --dry-run

demo-build:
	$(MAKE) -C examples/demo-target

demo-run:
	python examples/demo-workflow/run_demo.py --keep-workspace

demo-load:
	python examples/demo-workflow/load_demo_workspace.py

demo-clean:
	$(MAKE) -C examples/demo-target clean
	python -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in pathlib.Path('.').glob('demo-workspace')]"

runner-build:
	cd go/cancer-runner && go build -o ../../bin/cancer-runner ./cmd/cancer-runner

runner-test:
	cd go/cancer-runner && go test ./...

runner-clean:
	python -c "import pathlib; p=pathlib.Path('bin/cancer-runner'); p.unlink() if p.exists() else None; pe=pathlib.Path('bin/cancer-runner.exe'); pe.unlink() if pe.exists() else None"
