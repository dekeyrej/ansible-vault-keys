import configparser
import logging
import os
import sys

import ruamel.yaml
from ansible.constants import DEFAULT_VAULT_ID_MATCH
from ansible.parsing.vault import VaultLib, VaultSecret
from ruamel.yaml.comments import TaggedScalar
from ruamel.yaml.scalarstring import LiteralScalarString

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

yaml = ruamel.yaml.YAML()
yaml.preserve_quotes = True
yaml.default_flow_style = False

class AnsibleVaultKeys:
    def __init__(self, vault_password_file: str = ""):
        self.vault = self._initialize_vault(vault_password_file)

    def encrypt_keys(self, input_file, output_file, keys_to_encrypt = None, dry_run: bool = False):
        vars = self._read_input_file(input_file)
        keys_to_encrypt = list(set(keys_to_encrypt or []) | set(vars.get('encrypted_keys', [])))
        if 'encrypted_keys' in vars:
            logger.debug(f"Encrypted keys found: {vars['encrypted_keys']}")
            write_comment = False
        else:
            write_comment = True
        if keys_to_encrypt:
            expanded_keys = []
            for key in keys_to_encrypt:
                if '*' in key:
                    expanded_keys += self._expand_dot_path_wildcards(vars, key)
                else:
                    expanded_keys.append(key)
            encrypted_keys = []
            for key in expanded_keys:
                success = self._encrypt_dot_path_recursively(vars, key)
                if success:
                    encrypted_keys.append(key)
                else:
                    logger.warning(f"Dot-path key not found: {key}")
            vars['encrypted_keys'] = list(set(encrypted_keys))
            if write_comment:
                vars.yaml_set_comment_before_after_key('encrypted_keys', before='List of encrypted dot-paths')
            if dry_run:
                self._display_output(vars)
            else:
                self._write_output_file(output_file, vars)

    def decrypt_keys(self, input_file, output_file, dry_run: bool = False):
        vars = self._read_input_file(input_file)
        decrypted_keys = self._decrypt_all_tagged_scalars(vars)
        vars['encrypted_keys'] = list(set(decrypted_keys))
        if 'encrypted_keys' in vars:
            logger.debug(f"Encrypted keys found: {vars['encrypted_keys']}")
            write_comment = False
        else:
            write_comment = True
        if  write_comment:
            vars.yaml_set_comment_before_after_key('encrypted_keys', before='List of encrypted dot-paths')
        if dry_run:
            self._display_output(vars)
        else:
            self._write_output_file(output_file, vars)

    def load_yaml(self, input_file):
        vars = self._read_input_file(input_file)
        self._decrypt_all_tagged_scalars(vars)
        return vars
    
    def _find_ansible_config(self):
        # look for ansible.cfg in ./ansible.cfg, ~/.ansible.cfg, /etc/ansible/ansible.cfg
        config_paths = [
            './ansible.cfg',
            os.path.expanduser('~/.ansible.cfg'),
            '/etc/ansible/ansible.cfg'
        ]
        for path in config_paths:
            if os.path.exists(path):
                logger.debug(f"Found Ansible config at: {path}")
                return path
        logger.warning("No Ansible config found.")
        return None

    def _initialize_vault(self, password_file_path=None):
        logger.debug(f"Passed vault password file: {password_file_path}")
        if not password_file_path:
            config_file_path = self._find_ansible_config()
            if config_file_path:
                config = configparser.ConfigParser()
                config.read(config_file_path)
                password_file_path = config.get("defaults", "vault_password_file", fallback=password_file_path)
            else:
                logger.error("No Ansible config found.")
                sys.exit(1)
        try:
            with open(password_file_path, 'r') as pf:
                vault_password = pf.read().strip()
        except FileNotFoundError:
            logger.error(f"File not found: {password_file_path}")
            sys.exit(1)
        return VaultLib([(DEFAULT_VAULT_ID_MATCH, VaultSecret(vault_password.encode()))])

    def _ansible_vault_encrypt_str(self, value_str) -> str:
        try:
            encrypted_value = self.vault.encrypt(value_str)
            return encrypted_value.decode('utf-8')  # Decode bytes to string
        except Exception as e:
            logger.error(f"Error encrypting vault: {e}")
            return value_str
        
    def _ansible_vault_decrypt_str(self, value_str) -> str:
        try:
            # after ansible 2.18.11, the TaggedScalar must be converted to a string before decryption
            decrypted_value = self.vault.decrypt(str(value_str))
            return decrypted_value.decode('utf-8')  # Decode bytes to string
        except Exception as e:
            logger.error(f"Error decrypting vault: {e}")
            return value_str

    def _vault_tagged_scalar(self, value_str):
        if isinstance(value_str, TaggedScalar):  # it's already encrypted
            return value_str
        encrypted_value = self._ansible_vault_encrypt_str(value_str)
        if encrypted_value.startswith('$ANSIBLE_VAULT;'):
            return TaggedScalar(LiteralScalarString(encrypted_value), tag='!vault', style='|')
        else: # quietly failed to encrypt the string
            return encrypted_value
        
    # Reads a YAML input file and returns its contents as a Python object.
    def _read_input_file(self, file_path):
        try:
            with open(file_path, 'r') as f:
                return yaml.load(f)
        except ruamel.yaml.error.YAMLError as e:
            logger.error(f"Error loading YAML file: {e}")
            sys.exit(1)
        except FileNotFoundError:
            logger.error(f"File not found: {file_path}")
            sys.exit(1)

    def _write_output_file(self, file_path, data):
        with open(file_path, 'w') as f:
            yaml.dump(data, f)
        logger.info(f"Changes written to {file_path}")

    def _display_output(self, data):
        yaml.dump(data, sys.stdout)
        logger.info("No changes made.")

    # dotpath utilities for handling nested structures in YAML files.
    def _expand_dot_path_wildcards(self, data, path):
        """
        Expands wildcard dot-paths like 'servers.*.password' into concrete paths.
        Returns a list of matching dot-path strings.
        """
        def recurse(current, keys, prefix):
            if not keys:
                return [prefix]

            key = keys[0]
            rest = keys[1:]
            results = []

            if isinstance(current, dict):
                if key == '*':
                    for k in current:
                        results += recurse(current[k], rest, f"{prefix}.{k}" if prefix else k)
                elif key in current:
                    results += recurse(current[key], rest, f"{prefix}.{key}" if prefix else key)

            elif isinstance(current, list):
                if key == '*':
                    for i, item in enumerate(current):
                        results += recurse(item, rest, f"{prefix}.{i}" if prefix else str(i))
                elif key.isdigit() and int(key) < len(current):
                    results += recurse(current[int(key)], rest, f"{prefix}.{key}" if prefix else key)

            return results

        return recurse(data, path.split('.'), '')

    def _encrypt_dot_path_recursively(self, data, path):
        """
        Recursively traverses a dot-path and encrypts the final value.
        Supports dicts and lists. Returns True if encryption succeeded.
        """
        keys = path.split('.')
        current = data
        try:
            for i, key in enumerate(keys):
                is_last = i == len(keys) - 1
                # Handle list index
                if isinstance(current, list):
                    index = int(key)
                    if is_last:
                        current[index] = self._vault_tagged_scalar(current[index])
                        return True
                    current = current[index]
                # Handle dict key
                elif isinstance(current, dict):
                    if is_last:
                        if key in current:
                            current[key] = self._vault_tagged_scalar(current[key])
                            return True
                        else:
                            return False
                    current = current.get(key)
                else:
                    return False  # Unexpected structure
        except (KeyError, IndexError, ValueError, TypeError):
            return False

    def _decrypt_all_tagged_scalars(self, data, path_prefix=''):
        """
        Recursively decrypts all vault-tagged scalars in the structure.
        Returns a list of dot-paths that were decrypted.
        """
        decrypted_paths = []
        if isinstance(data, dict):
            for key, value in data.items():
                full_path = f"{path_prefix}.{key}" if path_prefix else key
                if isinstance(value, TaggedScalar):
                    data[key] = self._ansible_vault_decrypt_str(value)
                    decrypted_paths.append(full_path)
                else:
                    decrypted_paths += self._decrypt_all_tagged_scalars(value, full_path)

        elif isinstance(data, list):
            for i, item in enumerate(data):
                full_path = f"{path_prefix}.{i}" if path_prefix else str(i)
                if isinstance(item, TaggedScalar):
                    data[i] = self._ansible_vault_decrypt_str(item)
                    decrypted_paths.append(full_path)
                else:
                    decrypted_paths += self._decrypt_all_tagged_scalars(item, full_path)

        return decrypted_paths
