# Repository Guidelines

## Project Structure & Module Organization

- `app.py` contains the dependency-free Python web panel, configuration handling, and application startup.
- `monitoring.py` implements proxy access control, usage tracking, health checks, and scheduled monitoring.
- `static/` holds browser assets (`app.js` and `style.css`).
- `Dockerfile` builds the app and its `wireproxy` binary; `docker-compose.yml` defines the Linux host-network deployment. `install.sh` prepares local data and starts the service.
- `data/` is runtime state, including the SQLite database and private WireGuard configuration. Do not commit its contents or `.env` secrets.

## Build, Test, and Development Commands

- `docker compose up -d --build` builds and starts the service.
- `docker compose logs -f` follows application logs; `docker compose down` stops the service while retaining `./data`.
- `./install.sh` performs the documented first-time Linux setup and waits for the container health check.
- No automated test suite or test framework is present. For a local Python syntax check, run `python3 -m py_compile app.py monitoring.py` (this creates `__pycache__`; remove it before committing if generated).

## Coding Style & Naming Conventions

Use four spaces for Python indentation, standard-library facilities where practical, descriptive `snake_case` names for functions and variables, and `PascalCase` for classes. Keep browser JavaScript in `static/`, use two-space indentation there, and preserve the existing plain JavaScript style. Keep runtime configuration environment-driven and avoid adding dependencies without a clear need.

## Testing Guidelines

There are no repository tests or coverage requirements currently. For changes, run the syntax check above and build the container with `docker compose up -d --build`; then check `docker compose logs` and the configured `/healthz` endpoint. Exercise relevant panel or proxy behavior manually, especially for configuration, authentication, and failover changes.

## Commit & Pull Request Guidelines

This checkout has no Git history from which to infer commit conventions. Use a short imperative subject (for example, `Harden config validation`). Pull requests should describe the behavior change, list validation performed, link related issues when applicable, and include screenshots for visible UI changes.

## Security & Configuration

Never commit credentials, `.env`, database files, or WireGuard configs and keys. Preserve restrictive permissions for `data/`, and avoid exposing the panel or SOCKS listener beyond the intended interfaces. Treat backups as sensitive because they contain application data and configuration.
