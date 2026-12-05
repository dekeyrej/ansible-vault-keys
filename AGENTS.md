# Repository guide

- The setuptools package lives in `src/ansible_vault_keys/`. The console script and `python -m ansible_vault_keys` both dispatch to `cli.main`; `AnsibleVaultKeys` in `ansible_vault_keys.py` implements YAML, vault, and dot-path handling.
- Python >=3.11 is required. Install with `uv sync --extra dev` (or `pip install -e '.[dev]'`); build, twine, and bumpver are in the dev extra.
- Run tests from the repository root (fixtures use `tests/vault_password.txt`): `python -m pytest`, or target one with `python -m pytest tests/test_main.py::test_encrypt_and_view_flow`.
- After activating the development environment, `ruff check src` and `python -m build` are available; no project-specific lint or test configuration is defined.
- Release commands are in `instructions.txt`. Bumpver updates the versions in `pyproject.toml` and `src/ansible_vault_keys/__init__.py`; refresh `uv.lock` with `uv lock` after a version bump. Check `dist/` before `twine upload dist/*` so old artifacts are not included.

## Behavior and pitfalls

- Vault initialization requires `--vault-password-file` or `vault_password_file` in the first existing config among `./ansible.cfg`, `~/.ansible.cfg`, and `/etc/ansible/ansible.cfg`. Use a temporary password file and copies of sample YAML: output defaults to overwriting the input.
- YAML uses ruamel's round-trip loader/dumper with quote preservation and `!vault` tagged literal scalars. Encryption merges `--keys` with `encrypted_keys`; dot paths traverse mappings and list indices, and `*` expands to concrete paths.
