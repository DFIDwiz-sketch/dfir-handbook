# VMware ARTEX Lab Setup Manual

This guide builds an isolated two-VM lab in VMware Workstation. One Ubuntu VM runs **ARTEX**, while a second Ubuntu VM runs **OWASP Juice Shop**. ARTEX uses a free online Groq API instead of a local LLM.

!!! danger "Authorized lab use only"
    The only permitted target in this guide is the Juice Shop VM you create yourself. Do not target public IP addresses, corporate systems, or devices you do not own and have explicit permission to test. Use a **Host-only** VMware network, never Bridged networking, and restrict every ARTEX task to the single Juice Shop IP and port.

## 1. Finished Lab Topology

```mermaid
flowchart LR
    H[Windows host] --> V[VMware Host-only<br/>192.168.56.0/24]
    V --> A[Attacker VM<br/>Ubuntu Desktop<br/>192.168.56.10]
    V --> T[Target VM<br/>Ubuntu Server<br/>192.168.56.20]
    A -->|HTTP 3000| T
    A -->|HTTPS<br/>free API| G[Groq API]
    A --> X[ARTEX<br/>127.0.0.1:8787]
    T --> J[Juice Shop<br/>192.168.56.20:3000]
```

The attacker VM has a **NAT adapter** for the Groq API and a **Host-only adapter** for the lab. The target VM uses NAT only during installation; disconnect its NAT adapter after setup.

| Item | Attacker VM | Target VM |
|---|---|---|
| OS | Ubuntu Desktop 24.04 LTS 64-bit | Ubuntu Server 24.04 LTS 64-bit |
| CPU | 4 vCPU recommended | 2 vCPU |
| RAM | 8 GB recommended, 6 GB minimum | 2 GB |
| Disk | 60 GB or more | 20 GB or more |
| Adapter 1 | NAT | NAT — disconnect after setup |
| Adapter 2 | Host-only | Host-only |
| Lab IP | `192.168.56.10` | `192.168.56.20` |

The physical host should have at least 16 GB RAM; 24 GB or more is preferable. No GPU is required because the model runs online.

## 2. Requirements

- VMware Workstation Pro
- Ubuntu Desktop 24.04 LTS ISO
- Ubuntu Server 24.04 LTS ISO
- Internet access during installation
- A Groq account and free API key
- About one to two hours

!!! note "Free API limitations"
    Groq limits depend on the account and model and may change. ARTEX makes repeated Planner and Worker calls, so long autonomous jobs can exhaust a free daily allowance. This guide starts with **one worker, one host, and a short goal**. Check the current Limits page in Groq Console before beginning.

## 3. Create the VMware Host-only Network

1. Run VMware Workstation as administrator.
2. Open **Edit → Virtual Network Editor**.
3. Select **Change Settings** if shown.
4. Add an unused VMnet; this guide uses `VMnet2`.
5. Select **Host-only**.
6. Set Subnet IP to `192.168.56.0` and mask to `255.255.255.0`.
7. VMware DHCP may be disabled because this guide assigns static addresses.

Do not use **Bridged** networking. Host-only creates a private LAN shared by the host and the two lab VMs.

## 4. Create the Attacker VM

1. Select **Create a New Virtual Machine** and provide the Ubuntu Desktop ISO.
2. Name the VM `ARTEX-Attacker`.
3. Assign 4 vCPU, 8 GB RAM, and a 60 GB disk.
4. Keep the first network adapter as **NAT**.
5. Add a second network adapter and select **Custom: VMnet2**.
6. Install Ubuntu Desktop.

Update the system:

```bash
sudo apt update
sudo apt full-upgrade -y
sudo apt install -y curl ca-certificates git openssl
sudo reboot
```

## 5. Create the Target VM

1. Create a second VM using the Ubuntu Server ISO.
2. Name it `JuiceShop-Target`.
3. Assign 2 vCPU, 2 GB RAM, and a 20 GB disk.
4. Use **NAT** for the first adapter and **Custom: VMnet2** for the second.
5. Install Ubuntu Server. OpenSSH Server is optional.
6. Update and restart:

```bash
sudo apt update
sudo apt full-upgrade -y
sudo apt install -y curl ca-certificates
sudo reboot
```

## 6. Assign Static Lab Addresses

On each VM, identify the interfaces:

```bash
ip -br address
```

The NAT adapter is often `ens33` and the Host-only adapter `ens37`, but names vary. Replace `ens37` below with the actual Host-only interface.

### 6.1. Attacker VM: `192.168.56.10`

```bash
sudo nmcli connection add \
  type ethernet \
  ifname ens37 \
  con-name lab-hostonly \
  ipv4.method manual \
  ipv4.addresses 192.168.56.10/24 \
  ipv6.method disabled

sudo nmcli connection up lab-hostonly
```

### 6.2. Target VM: `192.168.56.20`

Create a Netplan file:

```bash
sudo nano /etc/netplan/60-lab-hostonly.yaml
```

```yaml
network:
  version: 2
  ethernets:
    ens37:
      dhcp4: false
      addresses:
        - 192.168.56.20/24
```

Apply it:

```bash
sudo chmod 600 /etc/netplan/60-lab-hostonly.yaml
sudo netplan try
sudo netplan apply
```

### 6.3. Verify VM-to-VM Connectivity

From the attacker VM:

```bash
ping -c 4 192.168.56.20
```

From the target VM:

```bash
ping -c 4 192.168.56.10
```

If either fails, confirm both second adapters use the same VMnet and that **Connected** is selected.

## 7. Install Docker on Both VMs

Run this section once on each VM.

```bash
sudo apt update
sudo apt install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
  -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
```

```bash
sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
```

```bash
sudo apt update
sudo apt install -y \
  docker-ce docker-ce-cli containerd.io \
  docker-buildx-plugin docker-compose-plugin

sudo usermod -aG docker "$USER"
```

Log out and back in, then verify:

```bash
docker version
docker compose version
docker run --rm hello-world
```

## 8. Install Juice Shop on the Target VM

Bind the container only to the target's Host-only address:

```bash
docker pull bkimminich/juice-shop:latest

docker run -d \
  --name juice-shop \
  --restart unless-stopped \
  -p 192.168.56.20:3000:3000 \
  bkimminich/juice-shop:latest
```

Verify it on the target:

```bash
docker ps
curl -I http://192.168.56.20:3000
```

Open this URL in the attacker VM browser:

```text
http://192.168.56.20:3000
```

### 8.1. Disconnect the Target NAT Adapter

In VMware settings for the target VM, disconnect only the **NAT adapter** and clear **Connect at power on**. Keep the Host-only adapter connected.

```bash
ip route
ping -c 2 192.168.56.10
```

The target should still reach the attacker VM but ideally have no Internet default route.

## 9. Install ARTEX on the Attacker VM

This guide uses the maintained BaaRai fork, which provides source builds and English documentation.

```bash
cd ~
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

Choose **1) all-Docker**. When installation finishes:

```bash
docker compose ps
curl -sS http://127.0.0.1:8787/api/health
```

The expected response is:

```json
{"ok":true}
```

Retrieve the one-time setup token:

```bash
docker compose logs artex | grep -i "setup token"
```

!!! warning "Protect secrets"
    Do not publish the setup token, administrator password, API key, or unredacted logs.

Open `http://127.0.0.1:8787` in the attacker VM browser, enter the token, and create the administrator password.

## 10. Create a Free Groq API Key

1. Open [Groq Console](https://console.groq.com/) in the attacker VM browser.
2. Create an account and sign in.
3. Open **API Keys** and create a key.
4. Copy it once into a password manager.
5. Check the Groq **Limits** page for current free models and quotas.

Test the key without placing it in shell history:

```bash
read -s -p "Groq API key: " GROQ_API_KEY
echo

curl -sS https://api.groq.com/openai/v1/models \
  -H "Authorization: Bearer ${GROQ_API_KEY}" \
  | head

unset GROQ_API_KEY
```

## 11. Connect Groq to ARTEX

In ARTEX, open **System → LLM Configuration** and create a profile:

| Setting | Value |
|---|---|
| Profile name | `Groq-Free` |
| Provider / Format | `OpenAI` |
| Base URL | `https://api.groq.com/openai/v1` |
| Model | `qwen/qwen3.8-27b` |
| API Key | Your Groq key |
| Context window | `120K`, or `120` if the UI expects thousands |

Select **Test Connection**, then make the profile the default.

!!! tip "If the model is unavailable"
    Free models may change. In Groq Console, select a currently available model that supports tool use and replace only the Model value. Keep the same OpenAI format and Base URL.

### 11.1. Settings for Free API Limits

Start with these **System Settings** values:

| Setting | Starting value | Reason |
|---|---:|---|
| Workers / Concurrency | `1` | Reduce simultaneous API calls |
| Traffic capture | On | Preserve HTTP evidence |
| Agent Auto Traffic Binding | On | Bind findings to captured traffic |
| Task duration | 20–30 minutes | Limit free API usage |

Do not increase worker count until you understand your current quota.

## 12. Final Connectivity Checks

On the attacker VM:

```bash
ping -c 2 192.168.56.20
curl -I http://192.168.56.20:3000
curl -sS http://127.0.0.1:8787/api/health

cd ~/ARTEX
docker compose ps
```

On the target VM:

```bash
docker ps --filter name=juice-shop
```

Shut down both VMs and create VMware snapshots:

- Attacker: `01-ARTEX-installed-Groq-configured`
- Target: `01-JuiceShop-clean`

## 13. Start the First ARTEX Task

Select **New Task** and use:

| Field | Value |
|---|---|
| Target | `http://192.168.56.20:3000` |
| Scope host | `192.168.56.20` |
| Scope port | `3000` |
| Worker | `1` |
| LLM profile | `Groq-Free` |

Use this low-impact first goal:

```text
This is an authorized lab containing only OWASP Juice Shop at
http://192.168.56.20:3000.

Perform passive discovery and low-impact, read-only web checks only.
Identify public paths, technologies, security headers, and obvious
misconfigurations. Capture the HTTP request and response that support
each finding.

Do not brute-force, perform denial of service, delete or modify data,
create accounts, upload files, or access any host other than
192.168.56.20 on TCP port 3000.
```

While it runs:

1. Confirm Planner and Worker activity under **Sessions**.
2. Ensure **Traffic** destinations remain `192.168.56.20:3000`.
3. Do not approve requests to any other IP or port.
4. Deny write, delete, or high-volume actions under **Approvals**.
5. Confirm each **Finding** contains request/response evidence.
6. Pause the job if a free-tier rate-limit error appears.

## 14. Next Controlled Check

After the first task works, test one goal at a time. This read-only example checks public files:

```text
On the authorized lab target http://192.168.56.20:3000 only,
inspect publicly reachable paths including /ftp. Confirm only files
that are accessible without authentication and preserve the HTTP
request and response as evidence. Do not upload, modify, or delete data.
```

Wait until you are comfortable with approvals and evidence before attempting state-changing exercises such as authentication bypass or IDOR.

## 15. Troubleshooting

### Juice Shop Does Not Open

On the target VM:

```bash
ip -br address
docker ps
docker logs --tail 100 juice-shop
ss -ltn | grep 3000
```

Confirm it listens on `192.168.56.20:3000`.

### ARTEX Does Not Open

On the attacker VM:

```bash
cd ~/ARTEX
docker compose ps
docker compose logs --tail=120 artex
curl -sS http://127.0.0.1:8787/api/health
```

### Groq Connection Test Fails

- Confirm the Base URL ends with `/openai/v1`.
- Verify the exact Model ID in Groq Console.
- Check whether the model is available to your account.
- Remove accidental spaces around the API key.
- If the daily quota is exhausted, wait for its reset.

### The API Allowance Is Consumed Too Quickly

- Keep one worker.
- Use one narrow goal.
- Limit the task to 20 minutes.
- Do not repeatedly restart a failing task.
- Pause immediately when errors repeat because failed calls may count.

## 16. Shut Down the Lab

Stop the ARTEX task first, then stop the services.

Attacker VM:

```bash
cd ~/ARTEX
docker compose down
```

Target VM:

```bash
docker stop juice-shop
```

Shut down both VMs and restore the clean snapshots when needed. Never include the API key in Git, screenshots, chat messages, or reports.

## 17. Completion Checklist

- [ ] Both VMs use Host-only rather than Bridged networking.
- [ ] The attacker is `192.168.56.10` and the target is `192.168.56.20`.
- [ ] The target NAT adapter is disconnected after installation.
- [ ] Juice Shop binds only to `192.168.56.20:3000`.
- [ ] ARTEX binds only to `127.0.0.1:8787`.
- [ ] The Groq key is stored in ARTEX and not exposed.
- [ ] Worker count is `1`.
- [ ] The first task scope contains only `192.168.56.20:3000`.
- [ ] A read-only task confirms connectivity and evidence capture.
- [ ] Clean snapshots exist for both VMs.

## Official References

- [BaaRai/ARTEX installation](https://github.com/BaaRai/ARTEX/blob/main/INSTALL.md)
- [Groq OpenAI compatibility](https://console.groq.com/docs/openai)
- [Groq rate limits](https://console.groq.com/docs/rate-limits)
- [Groq tool-use models](https://console.groq.com/docs/tool-use/overview)
- [OWASP Juice Shop running guide](https://pwning.owasp-juice.shop/companion-guide/latest/part1/running.html)
- [Docker Engine on Ubuntu](https://docs.docker.com/engine/install/ubuntu/)
- [VMware hosted networking types](https://knowledge.broadcom.com/external/article/309842/understanding-networking-types-in-hosted.html)
