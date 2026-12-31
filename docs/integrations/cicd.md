# CI/CD and infrastructure

The CI/CD system decides what to execute and when; the runtime executes it. The
script `integrations/examples/ci/pawaanpu-build.sh` contains the complete sequence:
workspace, sources, variables, temporary credentials, command with the live output,
artifacts and cleanup, also if the job is cancelled. The exit code is that of the
command.

    export PAWAANPU_ENDPOINT=tcp:build1.example.org PAWAANPU_CERT=... PAWAANPU_KEY=... PAWAANPU_CA=...
    BUILD_ARTIFACTS=dist BUILD_SECRETS=DEPLOY_TOKEN pawaanpu-build.sh make dist

| System | Example |
|---|---|
| GitLab CI | `integrations/gitlab/gitlab-ci.yml` |
| GitHub Actions | `integrations/github-actions` (composite action) |
| Jenkins | `integrations/jenkins/Jenkinsfile` |
| Buildkite, Tekton, Argo Workflows, Dagger... | the same script as step, in an image with `pawaanpuctl` |
| Go applications | `integrations/examples/go` |
| OpenTofu, Terraform | `integrations/opentofu/main.tf`: configuration and verification after the creation |
| Ansible | `integrations/examples/ansible/playbook.yml` |
| lxd-compose, ssh-compose | `integrations/examples/compose`: installation in containers and on hosts with SSH |
| MottainaiCI | executor `pawaanpu` of the agent, see `integrations/mottainai` |

Only the script and the Go example are verified by the tests; the definitions of the
single systems are examples to adapt.

Use a certificate for every project, with a policy like

```yaml
policies:
  ci:
    allow: [runtime.read, workspace.*, execution.*, archive.*, filesystem.*, secrets.inject, secrets.attach, secrets.revoke]
    deny: [execution.attach]
```

and separate runtimes for the projects that don't trust each other.
