# backlabel

agentic commerce utilizing backlabel governance

## Purpose

backlabel provides the technological foundation to establish and operate an independent node where each instance retains its own infrastructure, cryptographic identity and economic autonomy.

## System requirements

- Jekyll
- Arch Linux
- Root access and internet connectivity

It is designed for native deployment on physical or virtual infrastructure, without requiring any containerization or orchestration platforms like docker or kubernetes.

## Architecture

- Administration
- Development
- Production

## Governance

Siacoin (SC) is the official backlabel governance token.

## Independence

backlabel.me is an implementation of backlabel, not a prerequisite for implementing backlabel. No dependency on its commercial services or economic value proposition is required.

## Implementation

Configuration knowledge is maintained in machine-readable JSON, supported by native bash procedures and independent verification.

Implementation does not require artificial intelligence or a particular intelligence provider. Published procedures must be sufficient without access to previous conversations.

### Consistency across installations

backlabel aims to establish a consistent operational foundation across existing Arch Linux installations, independently of their underlying infrastructure. Configuration procedures assess the existing environment, preserve valid configurations and apply only necessary, explicitly authorised modifications. Infrastructure-specific characteristics determine the applicable implementation steps, not the overall methodology.

Consistency means satisfying established operational requirements, not reproducing identical configurations. An installation that already satisfies a requirement needs no modification for that requirement. Applicability across physical, virtual and cloud infrastructure is a design objective; independent validation remains outstanding.

### Continuous implementation

Review the published procedure, execute only authorised operations, assess the results, document generalisable findings, obtain authorisation for improvements, publish them and verify the updated procedure before relying on it. Keep instance-specific evidence private. Distinguish reference execution from independent verification and retain unresolved requirements explicitly.

## Bootstrap

Start with an existing Arch Linux installation, administrative access and internet connectivity. Use the same procedure on physical and virtual infrastructure.

Inspect the operating system and Git availability before making changes:

```bash
cat /etc/os-release
command -v git
```

If Git is absent, review the system and obtain human authorisation before installing it. On Arch Linux, perform a full system upgrade with the installation to avoid partial upgrades. Review package changes and preserve recovery access; stop if prerequisites or recovery arrangements are unclear. Run as root (or through an authorised privilege escalation mechanism):

```bash
pacman -Syu git
```

Do not reboot automatically. Review any kernel or service changes before continuing.

### Local repository ownership

Choose an instance-specific, non-root local account for repository ownership. Do not publish the actual account name or credentials. If an appropriate account already exists, reuse it after checking its identity and home directory.

In the following commands, replace `exampleuser` with the chosen local username:

```bash
id exampleuser
getent passwd exampleuser
```

If the account does not exist, review the intended username and obtain human authorisation before creating it. From the existing root session, run:

```bash
useradd --create-home --shell /bin/bash exampleuser
id exampleuser
getent passwd exampleuser
```

Stop if account creation or verification fails. Do not automatically grant administrative privileges, configure SSH access or set a password. Those are separate, explicitly authorised decisions. Preserve the existing administrative session and recovery access.

From the root session, switch to the intended local owner:

```bash
su - exampleuser
id
pwd
```

Confirm that the effective user is the intended non-root account and that the working directory is its home directory before cloning. If already logged in as that account, no switch is needed. Retain the root session for subsequent authorised administrative procedures.

As the intended repository owner on the local system, clone the public upstream repository (or substitute the URL of an independent fork) into a new directory:

```bash
git clone https://github.com/adrianusvandergrinten/backlabel.git
cd backlabel
git rev-parse HEAD
```

Record the commit locally for reproducibility. Review the published procedures before executing them. Enter the system directory:

```bash
cd system
```

Run the initial read-only inspection with root authority (use an authorised privilege escalation mechanism if not already root). When returning to an existing root session, the working directory may change. Navigate to the reviewed checkout using its absolute path (for example `/home/exampleuser/backlabel/system`); do not assume that `~` refers to the repository owner's home. Review the trusted script and ensure it has not changed before privileged execution:

```bash
bash inspect.sh
```

Review the findings before any further changes. Keep instance-specific evidence private. See [system/README.md](system/README.md) for subsequent procedures.

## Development status

backlabel is under active development. Implementation and verification status are documented individually.

Milestone 06: see [operational/README.md](operational/README.md) for the protected first-inspection implementation candidate and consolidated non-root reference verification. Permanent deployment, enrollment and delegation require separate human authorization.
