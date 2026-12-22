# forge-agent-infra

Dispatch an agent run on a per-job cloud VM; everything the agent
"writes" to the world leaves as **reviewable data**, and a trusted
host publishes it through a **gate**. The agent works on a freshly provisioned, ephemeral VM — full shell,
nested virtualization, the ability to boot real test VMs — under a
leakage surface of exactly one channel (the approved inference
endpoint), with every other byte path denied, scoped, or checked.

**This is a working system, not a product.** It has proven its
reference deployment end to end (dispatch → per-run environment →
gated publication), and it is honest about what is enforced versus
merely designed — the docs state both, with residuals named rather
than hidden. Nothing here is production-ready, supported, or
guaranteed.

## The architecture in one paragraph

Two planes. The **trusted plane** — a driver/publisher outside the
sandbox — holds every credential: it provisions the run, supervises
the session, and is the only thing that can write to your forge.
The **ephemeral guest plane** is a per-run cloud project: a guest VM
where the agent works (unprivileged by default, untrusted by
construction), an **appliance** VM that is the sole egress proxy,
DNS authority, and inference gateway, and optional identity-less
test subjects. The guest holds no credential that can write to the
exterior world: reads leave only as scoped requests through the
appliance, and writes leave only as a JSONL of **proposals** —
checked credential-free against caller-owned bounds, then applied by
the trusted publisher. A fully compromised guest gets "the reads and
inference the environment already had"; nothing more. The full
design, trust invariants, and acceptance tests:
[docs/architecture.md](docs/architecture.md).

## Run `lrd` in a container

```console
$ podman pull ghcr.io/cgwalters-forge/forge-agent-infra:latest
$ podman run --rm ghcr.io/cgwalters-forge/forge-agent-infra:latest version
```

The image ships `lrd` plus the deployer tooling it drives; it is
what the VM bootstrap and the runner lane run. For real workloads
pin the image **digest** from the latest GitHub Release, not
`:latest`.

For orchestration on your workstation — `lrd run`, `attach`, `outputs`
— use the toolbox image, which adds gcloud and tofu and takes
credentials from mounted paths (never baked into the image):

```console
$ podman run --rm -v "$PWD:/work" -v "$HOME/.config/gcloud:/work/.gcloud:rw" \
    ghcr.io/cgwalters-forge/forge-agent-infra-toolbox:latest run environments/my-env.ncl --run-id my-run
```

Images and the release binary are built on version tags (CI builds
the same artifacts, without publishing, on every PR). A static musl
binary is also published for hosts with no container runtime, and
building from source (`cargo build --release`) works for developing
an exact revision.

Note: the ghcr.io packages start private; the maintainer flips them
to public on the first release, after which anonymous pulls work.

## Getting started

- [Getting started](docs/getting-started.md) — what this repo is,
  build and run the engine against your own cloud project.
- [Architecture](docs/architecture.md) — the design's source of
  truth: the two planes, the trust invariants, egress, safe outputs,
  the runner model, the honest status of every claim.
- [Usage](docs/usage.md) — install the `lrd` CLI, write an
  environment spec, dispatch a run, read its outputs, and the trust
  boundary a deployer must uphold.
- [Why the fence](docs/rationale.md) — the reasoning behind the
  per-run, no-write-credential, propose-then-apply design, and the
  checklist for evaluating a candidate target.
- [Glossary](docs/glossary.md) — the vocabulary used across the docs.
- [Safe-outputs reference](docs/safe-outputs-reference.md) — the
  proposal vocabulary, format ceilings, quotas, and refusal rules.
- [Launch via a forge issue](docs/launch-via-gitlab.md) — the
  issue-driven run: file an issue, a bounded run launches.
- [Testing Farm and the fence](docs/testing-farm.md) — how Testing
  Farm works, where it differs, and what fenced test execution would
  take.
- [FAQ](docs/faq.md) — why per-job VMs, why safe outputs, and what
  the export does not include.
- [ADRs](docs/ADRs/) — the recorded architecture and security
  decisions (strict inbound allowlisting; strict egress via the
  appliance; VPC-SC registry isolation).

## Multi-cloud status

**GCP is the reference implementation; AWS and KubeVirt are
planned.** The spec, the dispatch pipeline, and the safe-outputs
channel are vendor-neutral by design — only the backend resource
plugin knows which cloud it is on — but only the GCP backend is
built and proven; nothing on AWS or KubeVirt exists yet. Base images
and provider selection are configuration, not code. The
generalization test and the vendor-neutral/vendor-shaped split are
in [architecture — multi-cloud](docs/architecture.md#multi-cloud).

## License

Dual-licensed under `Apache-2.0 OR MIT` — see
[LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT).

---

*This README was drafted with LLM assistance.*
