#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail

bin="${1:?usage: install-ci-tools.sh DIRECTORY source|image}"
mode="${2:?choose source or image}"
mkdir -p "$bin"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

download() {
  local url="$1" checksum="$2"
  curl --fail --silent --show-error --location --retry 2 --max-time 180 "$url" --output "$work/archive"
  printf '%s  %s\n' "$checksum" "$work/archive" | sha256sum --check --status
}

tar_tool() {
  local name="$1" member="$2"
  download "$3" "$4"
  tar -xOf "$work/archive" "$member" > "$work/$name"
  install -m 0755 "$work/$name" "$bin/$name"
}

binary() {
  local name="$1"
  download "$2" "$3"
  install -m 0755 "$work/archive" "$bin/$name"
}

install_yq() {
  binary yq https://github.com/mikefarah/yq/releases/download/v4.54.3/yq_linux_amd64 \
    129534601871538efe0ba4c5e62a34fb1d5f469bcb975c4fddeb467d82974973
}

case "$mode" in
  source)
    tar_tool cargo cargo-1.100.1-x86_64-unknown-linux-gnu/cargo/bin/cargo \
      https://static.rust-lang.org/dist/2026-11-27/cargo-1.100.1-x86_64-unknown-linux-gnu.tar.xz \
      f0a81f7ea2e3238e85fadb3b9f5bc03111ed368697a04dd350567f6ed836d638
    tar_tool shellcheck shellcheck-v0.11.0/shellcheck \
      https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.gz \
      b7af85e41cc99489dcc21d66c6d5f3685138f06d34651e6d34b42ec6d54fe6f6
    tar_tool cargo-audit cargo-audit-x86_64-unknown-linux-musl-v0.23.0/cargo-audit \
      https://github.com/rustsec/rustsec/releases/download/cargo-audit/v0.23.0/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz \
      4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811
    tar_tool gitleaks gitleaks \
      https://github.com/gitleaks/gitleaks/releases/download/v8.30.0/gitleaks_8.30.0_linux_x64.tar.gz \
      79a3ab579b53f71efd634f3aaf7e04a0fa0cf206b7ed434638d1547a2470a66e
    tar_tool helm linux-amd64/helm \
      https://get.helm.sh/helm-v3.22.2-linux-amd64.tar.gz \
      ceb5ab7ba9f8e973a79c23fe68b5932dbf4f943cb2de0679aaf54e68794a9ffd
    tar_tool actionlint actionlint \
      https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz \
      8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
    binary hadolint https://github.com/hadolint/hadolint/releases/download/v2.14.0/hadolint-linux-x86_64 \
      6bf226944684f56c84dd014e8b979d27425c0148f61b3bd99bcc6f39e9dc5a47
    install_yq
    ;;
  image)
    install_yq
    tar_tool trivy trivy \
      https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz \
      bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
    ;;
  *) echo "choose source or image" >&2; exit 2 ;;
esac
