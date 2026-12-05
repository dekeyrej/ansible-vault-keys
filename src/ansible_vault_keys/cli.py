import argparse

from ansible_vault_keys.ansible_vault_keys import AnsibleVaultKeys


def _read_commandline_args():
    ap = argparse.ArgumentParser(description="Selectively encrypt sensitive variables")
    ap.add_argument("command", choices=["encrypt", "decrypt", "view"], help="Command to execute")  # maybe "edit" in the future
    ap.add_argument("input", help="Path to input YAML file")
    ap.add_argument("--output", nargs="?", default=None, help="Path to output YAML file (optional), defaults to input file, will clobber without warning")
    ap.add_argument("--vault-password-file", default=None, help="Path to vault password file")
    ap.add_argument("--keys", nargs="+", default=[], help="Keys to encrypt")
    ap.add_argument("--dry-run", action="store_true", help="Show changes without writing to file")
    ap.add_argument("--version", action="store_true", help="Display current ansible-vault-keys version")
    return ap.parse_args()

def main():    
    args = _read_commandline_args()
    vault_password_file = args.vault_password_file
    avk = AnsibleVaultKeys(vault_password_file=vault_password_file)
    input_file = args.input
    output_file = args.output or input_file
    keys = args.keys
    dry_run = args.dry_run

    if args.version:
        import ansible_vault_keys
        print(ansible_vault_keys.__version__)
        return

    if args.command == "encrypt":
        avk.encrypt_keys(input_file, output_file, keys, dry_run)
    elif args.command == "decrypt":
        if dry_run:
            avk.decrypt_keys(input_file, output_file, dry_run=True)
        else:
            avk.decrypt_keys(input_file, output_file, dry_run=False)
    elif args.command == "view":
        avk.decrypt_keys(input_file, output_file, dry_run=True)
