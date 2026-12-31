# Non-Human Identity Security Lab — Architecture

## 1. Purpose

This project demonstrates enterprise service account security and non-human identity governance using Microsoft Active Directory and PowerShell.


## 2. Active Directory Structure

Domain: `adlab.local`

```text
DC=adlab,DC=local
└── OU=NonHumanIdentities
    ├── OU=ApplicationAccounts
    │   └── svc_nhi_app01
    ├── OU=DatabaseAccounts
    │   └── svc_nhi_db01
    ├── OU=ScheduledTaskAccounts
    │   └── svc_nhi_task01
    └── OU=LegacyServiceAccounts
        └── svc_nhi_legacy01
```

### Ownership and Auditing

- Dedicated human owner: `nhi.owner`
- Audit security group: `GG_NHI_ServiceAccount_Auditors`
- Ownership is documented using the AD `info` attribute.
- The owner account is disabled and has no elevated privileges.

## 3. Identity Types

### Standard Service Accounts
Dedicated domain accounts used by applications, services, and scheduled tasks.

### Group Managed Service Accounts (gMSA)
Managed domain accounts that support automatic password management and are suitable for supported Windows services and scheduled tasks.

## 4. Security Controls

- Least-privilege access.
- Dedicated service account ownership.
- Password and credential hygiene auditing.
- Detection of inactive accounts.
- Detection of excessive group membership.
- Controlled credential rotation.
- Audit logging and reporting.

## 5. Automation Components

- Service account provisioning.
- Service account inventory.
- Password and configuration auditing.
- Privileged access detection.
- Inactive account detection.
- Remediation recommendations.

## 6. Security Boundaries

The lab uses fictional accounts in a controlled Active Directory environment.

Scripts will support audit-only execution before any account or permission changes are made.

## 7. Expected Outcomes

- Centralized service account inventory.
- Improved visibility into non-human identities.
- Identification of risky configurations.
- Repeatable security audits.
- Documented remediation recommendations.
