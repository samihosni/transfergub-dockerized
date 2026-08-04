# deploy/collector — offline bundle builder

A disposable Rocky 9 VM, defined in code (`Vagrantfile`), that builds the offline install bundle the
airgapped targets need: the container **images** and the **RPM** repo. Because it's code, the build
environment is reproducible and throwaway — `vagrant up` to build, `vagrant destroy` to discard.

The bundle it produces (`images/` + `rpms/`) is what the Ansible deploy consumes once it's staged at
`/opt/fex-install/` on each target (the `podman` + `images` roles do the install/load).

## Requirements

- An **x86_64 host** — the images must match the RHEL 9.6 **x86_64** targets, so build on x86_64.
- **Vagrant** + any provider: `virtualbox`, `libvirt`, `vmware_desktop`, or `parallels` (the box
  publishes builds for all; resources are set per-provider in the `Vagrantfile`).
- **Internet** on the host (pulls base images + RPMs) and ~20 GB free for the box's container storage.

## Build the bundle

```bash
cd deploy/collector
vagrant up            # provisions the box AND runs collect.sh as the final step
vagrant provision     # rebuild the full bundle again on an existing box
```

`collect.sh` (run automatically by the second provisioner) builds the 11 app images, pulls the 6 runtime
images, saves them all to `images/*.tar.gz`, and vendors the podman/podman-compose/git RPM closure
(createrepo_c) into `rpms/` — pinned to Rocky 9.6 via `RPM_REPOS`. Output lands in
`deploy/collector/{images,rpms}` on your host via the synced folder. Then discard the box:

```bash
vagrant destroy -f
```

Carry `images/` + `rpms/` across the gap to each target's `/opt/fex-install/`, then deploy with Ansible
(see `deploy/README.md`).

## Notes

- **Builds from your working tree.** `/repo` is your live checkout, so uncommitted changes are included
  — handy for iterating; commit before cutting a real bundle.
- **9.6 RPM pinning.** `RPM_REPOS=vault-…-9.6,…` makes `collect.sh` vendor 9.6 RPMs regardless of the
  box's own (rolling) point release, so they match the RHEL 9.6 targets. It hard-fails if anything
  resolves to a newer minor.
- **Rebuild one image only** (e.g. after an app code change — the Dockerfiles still live in `docker/`):
  ```bash
  vagrant ssh -c 'sudo bash -c "cd /repo && podman build -t localhost/fex/apihub:airgap -f docker/apihub/Dockerfile . && podman save localhost/fex/apihub:airgap | gzip > deploy/collector/images/fex-apihub.tar.gz"'
  ```
- **Shared folder / Guest Additions.** If the VirtualBox shared folder doesn't mount (GA/VBox version
  gap), switch `/repo` to NFS — see the commented lines in the `Vagrantfile`. `vagrant-vbguest` 0.32.0
  crashes on Ruby 3.2+, so its auto-update is disabled in the `Vagrantfile`.
