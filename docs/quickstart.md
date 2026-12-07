# Fortlet quickstart

These commands are safe to run read-only against any inventoried host; the
 mutating bootstrap transaction itself is for disposable VMs only until
acceptance criteria in `docs/implementation-status.md` are verified.

## 1. Install the controller toolchain

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-controller.txt
ansible-galaxy collection install -r requirements.yml
```

## 2. Create an inventory

```bash
cp inventory/hosts.example.yml inventory/hosts.yml
# Edit: real hostname, SSH user, key path. Verify the host key fingerprint
# out-of-band (provider console or an established known_hosts entry).
```

Record the `fortlet_resource_profile` you want (`minimal`, `standard`,
`home-rich`) and, for home servers, group membership in `home_server`.

## 3. Plan (read-only)

```bash
ansible-playbook -i inventory/hosts.yml playbooks/bootstrap.yml --limit vps01 --check --diff
```

Check mode is a best-effort diff, not proof of connectivity.

## 4. First provisioning

```bash
ansible-playbook -i inventory/hosts.yml playbooks/bootstrap.yml --limit vps01
```

Access changes run `serial: 1`, `any_errors_fatal: true`. If the
independent SSH verification fails, the run stops with current access
untouched and the rollback timer stays armed.

## 5. Site (network + maintenance stack)

```bash
ansible-playbook -i inventory/hosts.yml playbooks/site.yml --limit vps01
```

## 6. Verify

```bash
ansible-playbook -i inventory/hosts.yml playbooks/verify.yml --limit vps01
```

## Local status after provisioning

```bash
systemctl list-timers 'fortlet-*'
sudo systemctl start fortlet-scan-images.service
journalctl -u fortlet-scan-images.service
sudo systemctl start fortlet-posture.service
cat /etc/fortlet/state/verify-latest.json
```

The thin wrapper alternative:

```bash
./scripts/fortlet plan bootstrap --limit vps01
./scripts/fortlet bootstrap --limit vps01
```
