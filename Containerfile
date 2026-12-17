# Multi-stage build on UBI10. No cloud credentials or tooling belong in
# the runtime image: the appliance authorizes itself with the metadata
# server token of its attached service account, never a key file.

FROM registry.access.redhat.com/ubi10/ubi AS build
ARG RUST_VERSION=1.95.0
RUN dnf install -y gcc gcc-c++ make curl findutils && \
    dnf clean all && \
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /rustup.sh && \
    sh /rustup.sh -y --default-toolchain ${RUST_VERSION} --profile minimal && \
    rm /rustup.sh
ENV PATH=/root/.cargo/bin:$PATH
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN --mount=type=cache,target=/root/.cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && \
    cp target/release/lrd /usr/local/bin/lrd

FROM registry.access.redhat.com/ubi10/ubi-minimal
COPY --from=build /usr/local/bin/lrd /usr/local/bin/lrd
# The one-image-pins-everything staging for the runner control VM
# (docs/research/runner-control-vm.md): the trusted tf module (what
# `lrd run --untrusted-job` provisions through; the infra/ssh-poc
# module, minus its state/tfvars — see .dockerignore) at the
# built-in <dir-of-lrd>/lrd-tf location, and the runner job
# environment spec. `lrd bootstrap runner-host` extracts both onto
# the control VM's host root, so a single digest pins the driver,
# the provisioner implementation and the spec together.
COPY infra/ssh-poc /usr/local/bin/lrd-tf
COPY environments/runner-host-job.ncl /usr/local/share/lrd/runner-host-job.ncl
# Bootstrap-runtime tools the ubi-minimal base lacks: nsenter
# (util-linux) for `nsenter -t 1 -m -r -w -- systemctl ...` against
# the host's systemd; curl, bash and tar for the container-local
# installer/download fetches (the dev bootstrap's curl | bash
# OpenCode installer, which unpacks its gzip'd release asset with
# tar; the runner-host bootstrap's pinned gitlab-runner/gcloud/tofu
# downloads, gcloud as a tarball and tofu as a zip — hence unzip).
# Host-side tools (dnf, chattr, systemctl, podman,
# firewall-offline-cmd) are deliberately NOT here: the bootstrap
# runs them via the chroot / nsenter boundaries from the HOST, which
# is the point of the boundary.
RUN microdnf install -y util-linux curl bash tar unzip && microdnf clean all
# Non-root, no shell entry point by default.
RUN mkdir -p /var/lib/lrd && chown 1000:0 /var/lib/lrd
USER 1000:0
WORKDIR /var/lib/lrd
ENTRYPOINT ["/usr/local/bin/lrd"]
