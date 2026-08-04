#!/bin/bash
# Provisions the Vagrant collector box so it's ready to run deploy/collector/collect.sh:
# installs the build prerequisites, drops in the Rocky 9.6 vault repos (so vendored RPMs match the
# RHEL 9.6 targets), and points Podman at docker.io for short base-image names.
set -euxo pipefail

# Build prerequisites (collect.sh also self-bootstraps these, but doing it here means `vagrant up`
# leaves a ready-to-collect box).
dnf install -y podman createrepo_c dnf-plugins-core epel-release git

# Rocky 9.6 VAULT repos — disabled by default; collect.sh enables them per-run via RPM_REPOS so the
# vendored RPMs are 9.6, regardless of the box's own (rolling) point release.
tee /etc/yum.repos.d/rocky-vault-9.6.repo >/dev/null <<'EOF'
[vault-baseos-9.6]
name=Rocky 9.6 Vault - BaseOS
baseurl=https://dl.rockylinux.org/vault/rocky/9.6/BaseOS/x86_64/os/
enabled=0
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9
[vault-appstream-9.6]
name=Rocky 9.6 Vault - AppStream
baseurl=https://dl.rockylinux.org/vault/rocky/9.6/AppStream/x86_64/os/
enabled=0
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9
EOF

# The app Dockerfiles use short base names (FROM python:3.12-slim, ...), so Podman must search docker.io.
install -d /etc/containers/registries.conf.d
printf 'unqualified-search-registries = ["registry.access.redhat.com", "registry.redhat.io", "docker.io"]\n' \
  > /etc/containers/registries.conf.d/998-fex-collector.conf

echo
echo ">> prerequisites installed; the build step (collect.sh) runs next."
