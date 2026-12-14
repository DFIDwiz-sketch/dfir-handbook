# 2. Deployment security and version checks { #deployment }

When taking over an existing ARTEX deployment, record the fork, release tag, running image digest and console exposure. Similarly named repositories can differ in image provenance, maintenance and defaults.

## Deployment review { #deployment-review }

| Area | Evidence to check |
| --- | --- |
| Provenance and version | Approved repository, release and commit, running image digest |
| Authentication and network | Console access paths, administrators, proxy and enforced egress policy |
| Model provider | Cloud or local inference, data paths, fallback providers and key storage |
| Data and recovery | Database access, report retention, protected backups and restore verification |

Service names and paths vary by environment. On an existing Docker host, these commands read image references and IDs.

```bash
docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}'
docker inspect --format '{{.Config.Image}} {{.Image}}' CONTAINER_NAME
docker image inspect --format '{{json .RepoDigests}}' IMAGE_ID
```

If `RepoDigests` is empty, check whether the image was built locally and inspect its build records. Tags alone provide weak evidence of provenance.

## CVE-2026-145659 { #cve-2026-145659 }

The affected BaaRai ARTEX versions are **0.6.0 through versions below 0.7.0**. Version **0.7.0** fixes this specific CVE. It affects destination validation for proxied requests. Compare the deployed image against the affected versions and review proxy and firewall records for connections to destinations outside the authorized scope. Assess other forks against their source and advisories. [TWCERT/CC advisory](https://www.twcert.org.tw/tw/cp-169-11547-18e18-1.html)

## Exercise and answer { #exercise }

The inventory shows a `latest` tag and the operator reports that patching is complete. What evidence should you ask for?

**Answer.** Ask for the running digest and the build provenance linking it to a release. Record who applied the update and when. Verify that firewall policy and critical audit records remain available after the change.
