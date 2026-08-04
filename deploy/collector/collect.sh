#!/usr/bin/env bash
#
# collect.sh — run this ONLINE on the collector VM.
#
# CRITICAL — the vendored RPMs must be the SAME MINOR as the targets (RHEL 9.6). Getting the
# minor wrong is fatal: a collector on Rocky's ROLLING repos serves 9.8, whose podman pulls a
# newer containers-common that FILE-CONFLICTS with the target's redhat-release-9.6. Two paths:
#   * BEST — a RHEL 9.6 collector (subscribed; `sudo subscription-manager release --set=9.6`).
#     Produces a fully RHEL-clean bundle.
#   * OK for dev/test — a Rocky box pinned to the 9.6 VAULT via RPM_REPOS (see step 4): add
#     dl.rockylinux.org/vault/rocky/9.6/{BaseOS,AppStream} as repos vault-baseos-9.6 /
#     vault-appstream-9.6, then set RPM_REPOS to them (+ epel). The container stack it vendors is
#     distro-neutral; any Rocky *base* packages stay inert on a RHEL target (step 4 warns).
# Step 4 HARD-FAILS if anything resolves to a newer minor than the target; it WARNS on Rocky base.
#
# It produces everything the airgapped RHEL 9.6 host needs to run the FEX /
# TransferHUB stack under Podman, entirely offline:
#
#   images/   per-image container tarballs (11 app images built here + 6 pulled)
#   rpms/     the Podman runtime + compose + git, as a self-contained dnf repo
#
# Nothing is built or downloaded on the airgap side — every apt/apk/pip install
# is baked into the images here, where there is internet.
#
# Usage:   ./collect.sh [image-tag]         (default tag: "airgap")
# Engine:  ENGINE=docker ./collect.sh       (default: podman)
# RPMs only (skip rebuilding images):  RPMS_ONLY=1 ./collect.sh
# Pin RPM resolution to given repos:   RPM_REPOS='vault-baseos-9.6,vault-appstream-9.6,epel,epel-cisco-openh264' RPMS_ONLY=1 ./collect.sh
#
set -euo pipefail

TAG="${1:-${FEX_IMAGE_TAG:-airgap}}"
ENGINE="${ENGINE:-podman}"

# The airgap target's RHEL minor. The vendored RPMs must match it (9.$TARGET_MINOR); the
# collector's repos MUST be pinned to that minor (see header). Step 4 enforces this.
TARGET_MINOR="${TARGET_MINOR:-6}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # deploy/collector
ROOT="$(cd "$HERE/../.." && pwd)"                       # repo root (build context)
IMAGES_DIR="$HERE/images"
RPMS_DIR="$HERE/rpms"
mkdir -p "$IMAGES_DIR" "$RPMS_DIR"

# The 11 services the compose file BUILDS (context: repo root, dockerfile: docker/<svc>/Dockerfile).
APP_SERVICES=(
  apihub apihub-nginx datamover-nginx frontend-internal frontend-external
  storage-broker webdav-auth sftp-gateway openldap starfish-mock nfs-seed
)

# The 6 fully-qualified images the compose file PULLS (alpine covers config-render + lustre-seed).
RUNTIME_IMAGES=(
  docker.io/library/postgres:16-alpine
  docker.io/clamav/clamav:1.5.3
  quay.io/keycloak/keycloak:26.0
  docker.io/prom/prometheus:v2.54.1
  docker.io/grafana/grafana:11.2.0
  docker.io/library/alpine:3.20
)

# Host packages the airgap RHEL 9.6 box needs to run the stack.
# podman-compose lives in EPEL; the rest resolve from BaseOS/AppStream.
RPMS=( podman podman-compose git )

say() { printf '\n\033[1;36m>> %s\033[0m\n' "$*"; }

# ── 0. Bootstrap the collector's OWN prerequisites ─────────────────────────
# A vanilla Rocky 9.6 ships none of these: the engine that builds/pulls/saves
# images, the dnf download plugin + createrepo_c that vendor the RPMs, EPEL (where
# podman-compose lives), and git. Install whatever is missing — the collector is
# online, so this is the one place that reaches the internet.
say "ensure collector prerequisites (needs sudo)"
need=()
if [ "$ENGINE" = podman ] && ! command -v podman >/dev/null 2>&1; then need+=(podman); fi
command -v createrepo_c    >/dev/null 2>&1 || need+=(createrepo_c)
command -v git             >/dev/null 2>&1 || need+=(git)
rpm -q dnf-plugins-core    >/dev/null 2>&1 || need+=(dnf-plugins-core)
rpm -q epel-release        >/dev/null 2>&1 || need+=(epel-release)
if [ ${#need[@]} -gt 0 ]; then
  echo "   installing: ${need[*]}"
  sudo dnf install -y "${need[@]}"
else
  echo "   all present"
fi

# The app Dockerfiles use short base names (FROM python:3.12-slim, debian:12-slim …),
# so Podman must search docker.io. Drop in a search list that includes it (a dedicated
# collector VM has no reason not to). No-op if the drop-in already exists.
DROPIN=/etc/containers/registries.conf.d/998-fex-collector.conf
if [ "$ENGINE" = podman ] && [ ! -f "$DROPIN" ]; then
  say "add docker.io to Podman's unqualified-search-registries"
  sudo install -d /etc/containers/registries.conf.d
  printf 'unqualified-search-registries = ["registry.access.redhat.com", "registry.redhat.io", "docker.io"]\n' \
    | sudo tee "$DROPIN" >/dev/null
fi

# Steps 1-3 (build/pull/save images) only run for a full bundle. RPMS_ONLY=1 skips them and
# goes straight to re-vendoring the RPM repo — use it when only the rpms/ need regenerating
# (e.g. re-pinning the collector to the right minor) and the image tarballs are already good.
if [ "${RPMS_ONLY:-0}" != 1 ]; then

# ── 1. Build the app images ────────────────────────────────────────────────
# NOTE: the Dockerfiles use short base names (FROM python:3.12-slim, debian:12-slim,
# alpine:3.20, nginx:1.28-alpine). Podman must be able to resolve those to docker.io —
# ensure /etc/containers/registries.conf has docker.io in unqualified-search-registries
# on THIS collector (see README).
for svc in "${APP_SERVICES[@]}"; do
  img="localhost/fex/${svc}:${TAG}"
  say "build $img"
  "$ENGINE" build -t "$img" -f "$ROOT/docker/${svc}/Dockerfile" "$ROOT"
done

# ── 2. Pull the runtime images ─────────────────────────────────────────────
for img in "${RUNTIME_IMAGES[@]}"; do
  say "pull $img"
  "$ENGINE" pull "$img"
done

# ── 3. Save every image to a per-image gzipped tarball ─────────────────────
save() {  # save <image-ref> <basename>
  say "save $1 -> images/$2.tar.gz"
  "$ENGINE" save "$1" | gzip -c > "$IMAGES_DIR/$2.tar.gz"
}
for svc in "${APP_SERVICES[@]}"; do save "localhost/fex/${svc}:${TAG}" "fex-${svc}"; done
save docker.io/library/postgres:16-alpine  postgres-16-alpine
save docker.io/clamav/clamav:1.5.3         clamav-1.5.3
save quay.io/keycloak/keycloak:26.0        keycloak-26.0
save docker.io/prom/prometheus:v2.54.1     prometheus-v2.54.1
save docker.io/grafana/grafana:11.2.0      grafana-11.2.0
save docker.io/library/alpine:3.20         alpine-3.20

fi   # end RPMS_ONLY guard (steps 1-3)

# ── 4. Vendor the host RPMs into an offline dnf repo ───────────────────────
# (dnf-plugins-core, epel-release and createrepo_c were installed in step 0.)
#
# Resolve the FULL recursive closure from the *repos* (installed-or-not) and download it.
# `dnf download --resolve` skips deps already on THIS collector — which then go missing from
# the airgap repo and break `dnf install podman` on a minimal target. repoquery --recursive
# walks the repo graph regardless of what's installed here (so it's also unaffected by podman
# being installed as the image-build engine).
#
# The collector MUST match the targets: SAME DISTRO and SAME MINOR (RHEL 9.$TARGET_MINOR). Then
# every base package in the closure is byte-identical to what's already on the target, so
# `dnf install` no-ops them and installs only the container stack. A mismatched collector is
# exactly what caused the containers-common-vs-redhat-release file conflict. The two guards
# below refuse a bundle from a newer minor (e.g. Rocky rolling → 9.8) or a different distro
# (Rocky base packages, which carry rocky-release/.rocky tags and conflict on RHEL).
say "reset rpms/ (drop any previous bundle so stale packages don't linger)"
rm -rf "${RPMS_DIR:?}"/*.rpm "$RPMS_DIR"/repodata

# Optionally restrict resolution to specific repos, regardless of what else is enabled or the
# collector's own base version. On a Rocky box updated past 9.$TARGET_MINOR, point this at the
# 9.$TARGET_MINOR vault so podman resolves to the right minor without disabling anything:
#   RPM_REPOS='vault-baseos-9.6,vault-appstream-9.6,epel,epel-cisco-openh264'
repo_args=()
[ -n "${RPM_REPOS:-}" ] && repo_args=(--disablerepo='*' --enablerepo="$RPM_REPOS")

say "resolve full dependency closure (target: EL 9.$TARGET_MINOR)"
mapfile -t CLOSURE < <(dnf repoquery "${repo_args[@]}" -q --requires --resolve --recursive "${RPMS[@]}" | sort -u)
echo "   ${#CLOSURE[@]} packages in the closure"

say "download into rpms/"
dnf download "${repo_args[@]}" --destdir "$RPMS_DIR" "${RPMS[@]}" "${CLOSURE[@]}"

# Guard 1 (HARD) — wrong MINOR: packages newer than the target break the install (el9 /
# el9_0..el9_$TARGET_MINOR are fine; el9_(TARGET_MINOR+1)+ is the file-conflict trap).
newer="$(ls "$RPMS_DIR" 2>/dev/null | grep -oE 'el9_[0-9]+' | sort -u \
          | awk -F_ -v m="$TARGET_MINOR" '$2 > m { print $0 }')"
if [ -n "$newer" ]; then
  echo >&2
  echo "ERROR: rpms/ has packages from a NEWER minor than el9_${TARGET_MINOR}:" >&2
  echo "$newer" | sed 's/^/         /' >&2
  echo "       The collector is resolving the wrong point release. Pin it to 9.${TARGET_MINOR}" >&2
  echo "       (RPM_REPOS=vault-*, or a RHEL 9.${TARGET_MINOR} collector — see header) and re-run." >&2
  exit 1
fi

# Guard 2 (WARN) — wrong DISTRO: Rocky base packages install fine on a RHEL target because they
# stay INERT (the target's same-version RHEL base already satisfies the deps, so dnf never picks
# them), but the bundle isn't RHEL-clean. Fine for a dev/test unblock; for a supportable prod
# bundle, collect on RHEL 9.$TARGET_MINOR.
rocky="$(ls "$RPMS_DIR" 2>/dev/null | grep -E '^rocky-(release|repos|gpg-keys)' || true)"
if [ -n "$rocky" ]; then
  echo >&2
  echo "WARNING: rpms/ contains ROCKY base packages — this collector isn't RHEL:" >&2
  echo "$rocky" | sed 's/^/         /' >&2
  echo "         They stay inert on a RHEL 9.${TARGET_MINOR} target (safe to proceed), but for a" >&2
  echo "         RHEL-clean prod bundle, collect on RHEL 9.${TARGET_MINOR}." >&2
fi

createrepo_c "$RPMS_DIR"

# ── 5. Manifest ────────────────────────────────────────────────────────────
{
  echo "FEX_IMAGE_TAG=$TAG"
  echo "engine=$("$ENGINE" --version)"
  echo "collector=$(cat /etc/redhat-release 2>/dev/null || uname -a)"
  echo "images=$(ls "$IMAGES_DIR"/*.tar.gz | wc -l)"
  echo "rpms=$(ls "$RPMS_DIR"/*.rpm 2>/dev/null | wc -l)"
} > "$HERE/MANIFEST.txt"

say "done"
echo "  images/  $(du -sh "$IMAGES_DIR" | cut -f1)  ($(ls "$IMAGES_DIR"/*.tar.gz | wc -l) tarballs)"
echo "  rpms/    $(du -sh "$RPMS_DIR"   | cut -f1)  ($(ls "$RPMS_DIR"/*.rpm 2>/dev/null | wc -l) packages)"
echo "  tag:     $TAG   (set FEX_IMAGE_TAG=$TAG on the airgap host, or keep the default)"
echo
echo "Next: carry the bundle (deploy/collector/{images,rpms}) across the gap, then deploy (see README)."
