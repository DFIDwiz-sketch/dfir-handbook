# 5. Asset graphs and integrations { #integrations }

When an address or service appears in the asset graph, check where the observation came from. Two names can point to the same host, and a DNS record may show a previous address. Review first seen, last seen and the sensor for each asset.

## Change audit { #change-audit }

| Capability | Audit question |
| --- | --- |
| MCP client and server | Is this an external tool the agent calls, or an interface for external clients to read or control ARTEX? Which identity has access? |
| Skills and custom tools | Who changed the definition, and which task used it? Do the change and call records agree on the version? |
| Model rotation | When did fallback occur, which provider received the request, and what data was sent? |
| Operator intervention | Who approved, denied or paused the activity? Does the state change match an outcome event? |
| Request limits and verification | Did observed traffic respect the volume policy? Does the verification record contain fresh evidence after remediation? |

Review granted permissions alongside observed calls. Links between call results, proxy and firewall policy, and the external service's audit trail help establish where data actually went.

## Exercise and answer { #exercise }

A model fallback and a DNS lookup for an unmanaged external domain occur within the same minute. Does this establish that data was transferred?

**Answer.** Correlate the provider change, connection outcome and service audit records. A DNS lookup shows name resolution was attempted. Even an established TLS session leaves the contents uncertain without independent evidence.
