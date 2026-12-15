# VM-Series active/passive HA pair (us-east-1a) + CGW + 2× VPN to TGW

| File | What it creates |
|---|---|
| `01-vmseries-ha.yaml` | 2 firewalls, 8 ENIs, floating secondary IPs, EIP association, 4 SGs, IAM role + instance profile, S3 bootstrap bucket |
| `02-cgw-vpn.yaml` | Customer gateway (floating untrust EIP, ASN 65000), 2 BGP VPN connections to the existing TGW, 2 new TGW route tables with VPN association/propagation |

Deploy 01 first. Deploy 02 once the firewalls are up.

## Interface layout (each firewall)

| ENI | PAN-OS | Subnet | Notes |
|---|---|---|---|
| eth0 | management (HA1) | mgmt 10.159.251.0/27 | outbound via NAT GW |
| eth1 | ethernet1/1 HA2 | ha2 10.159.251.64/28 | HA2 transport: UDP or IP (Ethernet not supported in AWS) |
| eth2 | ethernet1/2 untrust | untrust 10.159.251.96/27 | fw1 holds the floating secondary IP + EIP 34.195.172.41 |
| eth3 | ethernet1/3 trust | tgw 10.159.251.160/28 (us-east-1a) | fw1 holds the floating secondary IP |

On failover the passive peer calls `ec2:AssignPrivateIpAddresses` to take the secondary IPs, and the EIP moves with them.
In PAN-OS, configure the **floating secondary IPs** (stack outputs) on ethernet1/2 and ethernet1/3, not the primary ENI IPs.

## Before deploying

```bash
# EIP allocation ID for 34.195.172.41 (must not be associated elsewhere)
aws ec2 describe-addresses --region us-east-1 --public-ips 34.195.172.41 \
  --query 'Addresses[0].[AllocationId,AssociationId]' --output text
```

```bash
# VM-Series BYOL AMI for 11.1.13-h17 (accept the Marketplace BYOL subscription first)
aws ec2 describe-images --region us-east-1 --owners aws-marketplace \
  --filters 'Name=name,Values=PA-VM-AWS-11.1.13-h17*' \
  --query 'sort_by(Images,&CreationDate)[].[ImageId,Name,ProductCodes[0].ProductCodeId]' --output table
```

Pick the image whose name/product code is BYOL. Then fill every `TBD-*` value in `01-params.json` and `02-params.json`.

## Deploy

```bash
aws cloudformation deploy --region us-east-1 --stack-name autoagentfw-vmseries-ha \
  --template-file 01-vmseries-ha.yaml --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides file://01-params.json
```

```bash
aws cloudformation deploy --region us-east-1 --stack-name autoagentfw-cgw-vpn \
  --template-file 02-cgw-vpn.yaml --capabilities CAPABILITY_IAM \
  --parameter-overrides file://02-params.json
```

(`--parameter-overrides file://...json` needs AWS CLI v2.)

## TGW: ECMP vs. no ECMP

Two VPNs = 4 tunnels, all BGP.

Current TGW `tgw-0014a466e48211b51`: Amazon ASN **65100**, VPN ECMP **enabled**, default route-table association/propagation **disabled**. So each VPN attachment must be associated and propagated manually (below).

**With ECMP** (active/active across tunnels, aggregate bandwidth):
```bash
aws ec2 modify-transit-gateway --region us-east-1 --transit-gateway-id <tgw-id> \
  --options VpnEcmpSupport=enable
```
- Firewall: enable ECMP on the virtual router (max paths 4) and BGP multipath. Advertise the same prefixes with the same AS path on all 4 tunnels.
- Return traffic may arrive on any tunnel. Put all 4 tunnel interfaces in the same zone.

**Without ECMP** (single active tunnel, the rest standby):
```bash
aws ec2 modify-transit-gateway --region us-east-1 --transit-gateway-id <tgw-id> \
  --options VpnEcmpSupport=disable
```
- TGW picks one best path. To control which one, AS-path prepend on the backup tunnels from the firewall (e.g. VPN1-T1 none, VPN1-T2 +1, VPN2-T1 +2, VPN2-T2 +3), and use local-preference on inbound routes.

**TGW route tables (route domains, per the design diagram)** — stack 02 creates and wires these:

| Route table | Associated | Contents |
|---|---|---|
| `<prefix>-tgw-rt-fw-agent-zone` | VPN 1 (→ firewall Agent Zone) | Only routes to Green Agent IP space. Propagate the Green Agent VPC attachment here later. |
| `<prefix>-tgw-rt-fw-trusted-zone` | VPN 2 (→ firewall Trusted Zone) | Green Agent CIDR blackholed (set `GreenAgentCidr`). All other SLM routes: propagate the other spoke attachments here later. |

Spoke route domains (existing/later, not in this stack):
- Green Agent VPC RT: default route via VPN 1 (propagate VPN 1 here), so all agent traffic hits the Agent Zone.
- Green VPC and Blue/Green VPC RTs: blackhole Green Agent CIDR; propagate VPN 2 (learns the Agent NAT IP space the firewall advertises).

With ECMP enabled, each VPN's 2 tunnels are used active/active. ECMP does not span the two VPNs, because each is in its own route domain.

Firewall side: VPN 1 tunnels in the Agent zone, VPN 2 tunnels in the Trusted zone. NAT agent traffic to the Agent NAT IP space and advertise that space over VPN 2's BGP only.

Manual equivalent, for reference:
```bash
ATT=$(aws ec2 describe-transit-gateway-attachments --region us-east-1 \
  --filters Name=resource-id,Values=<vpn-id> --query 'TransitGatewayAttachments[0].TransitGatewayAttachmentId' --output text)
aws ec2 associate-transit-gateway-route-table --region us-east-1 --transit-gateway-route-table-id <tgw-rtb> --transit-gateway-attachment-id $ATT
aws ec2 enable-transit-gateway-route-table-propagation --region us-east-1 --transit-gateway-route-table-id <tgw-rtb> --transit-gateway-attachment-id $ATT
```
Repeat for each VPN.

## After deploying

1. SSH to each firewall's management IP as `admin` with the key pair, then set the admin password.
2. Apply the Flex credits auth code. Unlicensed BYOL has no serial number, so **Panorama registration and HA need the licence first**.
3. HA (both): active/passive, HA1 = management port (peer = other firewall's mgmt IP), HA2 = ethernet1/1 with IP or UDP transport, priorities fw1=100 and fw2=200, preemption per policy.
4. Interfaces: ethernet1/2 = floating untrust IP, ethernet1/3 = floating trust IP.
5. Connect to Panorama (device group, template stack, auth key).
6. VPN: download the AWS config for each VPN (vendor Palo Alto), then build IKE gateways, IPsec tunnels, tunnel interfaces and BGP peers (TGW ASN ↔ 65000). Source is the floating untrust IP. The peer sees the EIP, so set the IKE local ID to 34.195.172.41 or use NAT-T.
7. Once tunnels are up, narrow `VpnPeerCidr` on the untrust SG to the 8 AWS tunnel outside IPs.
8. Route table updates (planned later).
9. Test failover: suspend fw1 and confirm the secondary IPs and EIP move to fw2, BGP re-establishes, and traffic resumes.
