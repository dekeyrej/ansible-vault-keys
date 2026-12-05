import pytest
from ruamel.yaml.comments import TaggedScalar
from ruamel.yaml.scalarstring import LiteralScalarString

from ansible_vault_keys import AnsibleVaultKeys


@pytest.fixture
def vault():
    return AnsibleVaultKeys("tests/vault_password.txt")

@pytest.fixture
def vault_no_ansible_cfg(monkeypatch):
    monkeypatch.setattr(AnsibleVaultKeys, "find_ansible_config", lambda: None)
    return AnsibleVaultKeys(None)

# 1
def test_encrypt_decrypt_roundtrip(vault):
    original = "hunter2"
    encrypted = vault._ansible_vault_encrypt_str(original)
    decrypted = vault._ansible_vault_decrypt_str(encrypted)
    assert decrypted == original
#2
def test_encrypt_decrypt_failed_roundtrip(vault):
    original = "hunter2"
    encrypted = vault._ansible_vault_encrypt_str(original)
    # Simulate failure by passing corrupted encrypted string
    decrypted = vault._ansible_vault_decrypt_str(encrypted + "corruption")
    assert decrypted != original
#3
def test_vault_tagged_scalar_format(vault):
    value = "hunter2"
    tagged = vault._vault_tagged_scalar(value)
    assert isinstance(tagged, TaggedScalar)
    assert tagged.tag == "!vault"
    assert isinstance(tagged.value, LiteralScalarString)
    assert tagged.style == "|"
#4
def test_vault_tagged_scalar_passthrough(vault):
    value = "already_encrypted"
    tagged = TaggedScalar(LiteralScalarString(value), tag="!vault", style="|")
    result = vault._vault_tagged_scalar(tagged)
    assert result is tagged  # should return unchanged
#5
def test_vault_tagged_scalar_passthrough2(monkeypatch,vault):
    monkeypatch.setattr(vault.vault, "encrypt", lambda x: (_ for _ in ()).throw(Exception("fail")))
    value = "already_encrypted"
    result = vault._vault_tagged_scalar(value)
    assert result is value  # should return unchanged
#6 
def test_encrypt_failure(monkeypatch, vault):
    monkeypatch.setattr(vault.vault, "encrypt", lambda x: (_ for _ in ()).throw(Exception("fail")))
    result = vault._ansible_vault_encrypt_str("hunter2")
    assert result == "hunter2"  # fallback to original
# #7 - failing
# def test_initialize_vault_no_password_file_no_ansible_cfg(vault_no_ansible_cfg):
#     # Simulate no ansible.cfg found
#     # monkeypatch.setattr(vault_no_passwordfile, "_find_ansible_config", lambda: None)

#     # Expect sys.exit(1) due to missing password file
#     with pytest.raises(SystemExit) as excinfo:
#         vault_no_ansible_cfg(None)

#     assert excinfo.value.code == 1
#8
def test_initialize_vault_no_password_file_no_ansible_cfg2(monkeypatch):
    # Simulate no ansible.cfg found
    monkeypatch.setattr("os.path.exists", lambda x: False)

    # Expect sys.exit(1) due to missing password file
    with pytest.raises(SystemExit) as excinfo:
        AnsibleVaultKeys(None)

    assert excinfo.value.code == 1
#9
# def test_initialize_vault_with_config_fallback(tmp_path):
#     # Create a vault password file
#     vault_file = tmp_path / "vault_password.txt"
#     vault_file.write_text("hunter2")

#     # Create a fake ansible.cfg that points to it
#     config_file = "./ansible.cfg"
#     with open(config_file, "w") as f:
#         f.write(f"""
# [defaults]
# vault_password_file = {vault_file}
# """)

#     # Call initialize_vault with None to trigger fallback
#     vault = AnsibleVaultKeys(None)

#     # Assert it can encrypt/decrypt a known string
#     encrypted = vault.vault.encrypt("secret").decode("utf-8")
#     decrypted = vault.vault.decrypt(encrypted).decode("utf-8")
#     assert decrypted == "secret"
# #10 - failing
# def test_initialize_vault_with_config_fallback_no_ansible_cfg(monkeypatch, vault_no_ansible_cfg):
#     # monkeypatch.setattr(AnsibleVaultKeys, "_find_ansible_config", lambda: None)
#     # Call initialize_vault with None to trigger fallback
#     with pytest.raises(SystemExit) as excinfo:
#         vault = vault_no_ansible_cfg(None)
#     # capture = capsys.readouterr()
#     # assert "No Ansible config found." in capture.out
#11
def test_initialize_vault_not_found_password_file(monkeypatch):
    # Simulate no ansible.cfg found
    # monkeypatch.setattr("ansible_vault_keys.vault_utils.find_ansible_config", lambda: None)

    # Expect sys.exit(1) due to missing password file
    with pytest.raises(SystemExit) as excinfo:
        AnsibleVaultKeys("non_existent_file.txt")

    assert excinfo.value.code == 1