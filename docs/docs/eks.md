# EKS

The `methodaws eks` family of commands provide information about an account's EKS clusters and Kubernetes credentials.

## Usage
```bash
methodaws eks [command]
```

## Available Commands
- **enumerate**: Gather information about all EKS clusters the provided credentials have access to
- **creds**: Generate Kubernetes credentials for an EKS cluster

## Commands

### Enumerate

The enumerate command will gather information about all of the EKS clusters that the provided credentials have access to.

#### IP network context

Node and pod resources retain `ipAddresses` and add `ipAddressNetworkContexts`.
Contexts report `candidateVpcs` from matching interfaces. When the node has an EC2
`providerId`, the lookup is constrained to that instance; otherwise matches are
limited only by the caller's visibility in the scanned region. The CLI does not
choose scope or assume a node, pod, or endpoint belongs to the cluster VPC.
Even one candidate is evidence rather than confirmed ownership. Overlay addresses
without an interface match remain unresolved.

Services retain `clusterIpAddress` and add `clusterIpAddresses` for dual-stack
service addresses. Processors should scope these addresses using the enclosing
cluster ARN, not its VPC. Headless services have no ClusterIP. External address and
endpoint contexts are separate from ClusterIPs and contain candidate evidence only.
This does not expand the existing selection of externally accessible services.

Enrichment requires `ec2:DescribeNetworkInterfaces`, `ec2:DescribeVpcs`, and
`ec2:DescribeSubnets`. Lookup failures retain the original resources and appear in
report errors. Candidate lookup is limited to private and shared addresses; existing
address values are preserved.

#### Usage

```bash
methodaws eks enumerate --regions us-east-1 --output json
```

#### Help Text

```bash
$ methodaws eks enumerate -h
Enumerate EKS instances

Usage:
  methodaws eks enumerate [flags]

Flags:
  -h, --help   help for enumerate

Global Flags:
  -o, --output string         Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string    Path to output file. If blank, will output to STDOUT
  -q, --quiet                 Suppress output
  -r, --regions stringArray   AWS Regions to search for resources. You can specify multiple regions by providing the flag multiple times. If blank, will search all regions.
  -v, --verbose               Verbose output
```

### Creds

The creds command generates Kubernetes credentials for an EKS cluster, allowing you to connect to and manage the cluster with kubectl or other Kubernetes tools.

#### Usage

```bash
methodaws eks creds --regions us-east-1 --name <cluster-name> --output json
```

#### Help Text

```bash
$ methodaws eks creds -h
Generate a K8s Credential for an EKS instance

Usage:
  methodaws eks creds [flags]

Flags:
  -h, --help          help for creds
      --name string   Name of the EKS cluster

Global Flags:
  -o, --output string         Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string    Path to output file. If blank, will output to STDOUT
  -q, --quiet                 Suppress output
  -r, --regions stringArray   AWS Regions to search for resources. You can specify multiple regions by providing the flag multiple times. If blank, will search all regions.
  -v, --verbose               Verbose output
```
