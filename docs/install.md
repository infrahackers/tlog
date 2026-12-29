# More on installing

[tlog](../README.md) · [docs](README.md)

The releases, the install script and installing by hand are in [Installing](../README.md#installing).

## With Ansible

Pin the checksum next to the version. Then the binary is the one you looked at when you chose that version, whatever
the release holds later:

```yaml
- name: Ensure tlog is installed
  ansible.builtin.get_url:
    url: "https://github.com/infrahackers/tlog/releases/download/v{{ tlog_version }}/tlog-linux-amd64"
    checksum: "sha256:{{ tlog_sha256 }}" # the line of tlog-linux-amd64 in that release's SHA256SUMS
    dest: /usr/local/bin/tlog
    mode: "0755"
```

Simpler, but it trusts the release each time it downloads: let `get_url` look the checksum up itself.

```yaml
    checksum: "sha256:https://github.com/infrahackers/tlog/releases/download/v{{ tlog_version }}/SHA256SUMS"
```
