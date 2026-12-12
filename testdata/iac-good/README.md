# iac-good fixture

A known-good infrastructure fixture: pinned Terraform with encrypted,
private storage; Ansible with vault references and no_log; a pinned
non-root Dockerfile with a healthcheck and .dockerignore; and compose
services pinned, loopback-bound, with restart policies and secrets
referenced from the environment. The gate must PASS this tree at the
paid profile with no findings.
