import os
import tempfile

import pytest
from ruamel.yaml import YAML

from ansible_vault_keys import AnsibleVaultKeys

yaml = YAML()
yaml.preserve_quotes = True
yaml.default_flow_style = False

@pytest.fixture
def vault():
    return AnsibleVaultKeys("tests/vault_password.txt")

def test_read_input_file_parses_yaml(vault):
    sample = """
    # This is a comment
    username: admin
    password: secret
    """
    with tempfile.NamedTemporaryFile(mode="w+", delete=False) as f:
        f.write(sample)
        f.flush()
        path = f.name

    data = vault._read_input_file(path)
    assert data["username"] == "admin"
    assert data["password"] == "secret"
    os.remove(path)

def test_read_input_file_parses_bad_yaml(vault):
    sample = """
    # This is a comment
    username:admin
    password: secret
    """
    with tempfile.NamedTemporaryFile(mode="w+", delete=False) as f:
        f.write(sample)
        f.flush()
        path = f.name

    with pytest.raises(SystemExit):
        vault._read_input_file(path)

    os.remove(path)

def test_read_input_file_parses_non_existent_yaml(vault):

    with pytest.raises(SystemExit):
        vault._read_input_file('non_existent_file.yaml')


def test_write_output_file_preserves_formatting(vault):
    data = {
        "username": "admin",
        "password": "secret"
    }
    with tempfile.NamedTemporaryFile(mode="w+", delete=False) as f:
        path = f.name

    vault._write_output_file(path, data)

    with open(path, "r") as f:
        output = f.read()

    assert "username: admin" in output
    assert "password: secret" in output
    os.remove(path)

def test_round_trip_preserves_data(vault):
    original = {
        "username": "admin",
        "password": "secret"
    }
    with tempfile.NamedTemporaryFile(mode="w+", delete=False) as f:
        path = f.name

    vault._write_output_file(path, original)
    loaded = vault._read_input_file(path)
    assert loaded == original
    os.remove(path)