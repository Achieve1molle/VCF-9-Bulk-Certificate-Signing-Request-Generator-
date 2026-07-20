# VCF 9.1 Certificate Inventory and CSR Request Generator

**Production version:** v2.7  
**Script name:** `VCF91-Certificate-Inventory-CSR-Generator-v2.7.ps1`  
**Author:** Michael Molle  
**Runtime:** Windows PowerShell 7+ with WPF  
**Primary use case:** Inventory VCF 9.1 component certificates, prepare CSR input, generate and track CSRs, and download completed CSRs as FQDN-named PEM files.

## Overview

The VCF 9.1 Certificate Inventory and CSR Request Generator is a WPF-based PowerShell utility for administering certificate-signing requests through the supported VCF Operations Fleet Certificate Management API.

The tool provides an operator-guided workflow to:

1. Load VCF SSO API-token metadata.
2. Exchange the API token for a short-lived bearer access token.
3. Query the VCF Operations TLS certificate inventory.
4. Export one editable CSR-request row per discovered node or VIP.
5. Validate a completed CSR CSV.
6. Submit each CSR request.
7. Poll each workflow until it reaches a terminal state.
8. Fetch completed CSRs by common name.
9. Save each CSR as `<fqdn>.csr` in an operator-selected folder.

## Key Capabilities

### Authentication

- Loads token metadata from a text file.
- Uses the configured VCF SSO token endpoint.
- Exchanges the API token for a short-lived bearer token.
- Refreshes the access token when required.
- Keeps token values in memory and does not write token values to logs or exports.
- Skips HTTPS certificate validation for appliance API communication.

### Certificate inventory

- Queries:

  ```text
  POST /suite-api/api/fleet-management/certificate-management/certificates/query
  ```

- Retrieves TLS certificate records from VCF Operations.
- Preserves separate certificate records for nodes and VIPs.
- Excludes ESXi certificate records from the CSR workflow.
- Captures appliance FQDN, appliance type, category, common name, DNS SANs, and IP SANs.
- Resolves DNS A records when certificate inventory does not return an IP SAN.

### CSR CSV generation and validation

- Exports `csrrequest.csv` with one row per eligible certificate record.
- Includes:
  - appliance FQDN,
  - appliance type,
  - certificate category,
  - common name,
  - DNS SANs,
  - IP SANs,
  - organization,
  - organizational unit,
  - country,
  - state or province,
  - locality,
  - email,
  - key size.
- Validates required administrator-supplied fields before submission.
- Supports RSA key sizes represented by VCF Operations values such as `KEY_2048`.

### CSR generation and tracking

- Submits each CSR using:

  ```text
  POST /suite-api/api/fleet-management/certificate-management/csrs
  ```

- Uses the supported `GenerateCsrData` contract:

  ```json
  {
    "certificateId": "<certificateResourceKey>",
    "generateCsrSpec": {
      "commonName": "<fqdn>",
      "country": "US",
      "email": "<email>",
      "keySize": "KEY_2048",
      "keyAlgorithm": "RSA",
      "locality": "<city>",
      "organization": "<organization>",
      "orgUnit": "<organizational-unit>",
      "state": "<state>",
      "subjectAltNames": {
        "dns": ["<fqdn>"],
        "ip": ["<ip-address>"]
      }
    }
  }
  ```

- Extracts the returned `requestId`.
- Polls:

  ```text
  GET /suite-api/api/workflows/requests/{requestId}
  ```

- Polls every three seconds for up to 15 minutes.
- Marks a row successful only after the workflow reaches `COMPLETED` or another recognized success state.
- Reports workflow failures and returned `errorCause` details.

### CSR download

- Opens a folder picker for the download destination.
- Queries each completed CSR by exact common name:

  ```text
  GET /suite-api/api/fleet-management/certificate-management/csrs?commonName={fqdn}
  ```

- Reads results from `certificateSignatureInfo`.
- Requires an exact common-name match.
- Extracts and validates the `csr` property.
- Normalizes PEM formatting and wraps Base64 content at 64 characters per line.
- Writes each CSR as:

  ```text
  <commonName>.csr
  ```

- Continues processing remaining rows if an individual CSR download fails.

## End-to-End Workflow

```mermaid
sequenceDiagram
    autonumber
    participant Admin as Administrator
    participant Tool as Automation Host<br/>(PowerShell 7 / WPF)
    participant SSO as VCF SSO<br/>(Token Endpoint)
    participant Ops as VCF Operations<br/>(Fleet Certificate API)
    participant Workflow as VCF Workflow Service
    participant Folder as Selected Output Folder

    Admin->>Tool: Start script and enter/load connection details
    Admin->>Tool: Load Token.txt or populate token fields
    Tool->>SSO: POST API-token exchange
    SSO-->>Tool: Short-lived bearer access token
    Admin->>Tool: Test Connection
    Tool->>Ops: Authenticated API request
    Ops-->>Tool: Connection accepted

    Admin->>Tool: Pull Inventory
    Tool->>Ops: POST certificate-management/certificates/query
    Ops-->>Tool: Certificate inventory and certificateResourceKey values
    Tool->>Tool: Exclude ESXi records<br/>normalize FQDN, DNS SAN, and IP SAN values
    Tool-->>Admin: Display TLS Certificate Inventory

    Admin->>Tool: Generate csrrequest.csv
    Tool->>Folder: Write editable CSR request CSV
    Folder-->>Admin: csrrequest.csv available
    Admin->>Tool: Load completed csrrequest.csv
    Tool->>Tool: Validate all CSR rows

    loop For every valid CSV row
        Tool->>Ops: POST certificate-management/csrs<br/>certificateId + generateCsrSpec
        Ops-->>Tool: requestId and INPROGRESS state
        loop Poll until terminal state
            Tool->>Workflow: GET workflows/requests/{requestId}
            Workflow-->>Tool: INPROGRESS / COMPLETED / FAILED
        end
        alt Workflow completed
            Tool->>Folder: Save submission and completed workflow JSON
            Tool-->>Admin: Row status = Success
        else Workflow failed or timed out
            Tool->>Folder: Record failure details in log and results CSV
            Tool-->>Admin: Row status = Failed
        end
    end

    Admin->>Tool: Download all generated CSRs
    Admin->>Tool: Select destination folder
    loop For every completed CSR row
        Tool->>Ops: GET certificate-management/csrs?commonName={fqdn}
        Ops-->>Tool: certificateSignatureInfo with CSR PEM
        Tool->>Tool: Validate and normalize PEM
        Tool->>Folder: Write {fqdn}.csr
    end
    Folder-->>Admin: FQDN-named CSR files available
```

## Prerequisites

### Workstation

- Windows workstation or management VM.
- PowerShell 7 or later.
- WPF and Windows Forms support.
- Network reachability to:
  - VCF Operations,
  - the VCF SSO token endpoint,
  - DNS servers used by the workstation.

### VCF permissions and data

- VCF SSO API token with sufficient VCF Operations certificate-management privileges.
- VCF Operations FQDN.
- Token endpoint.
- Client ID required by the environment.
- Completed organization and subject fields for CSR generation.

### PowerShell modules

No external PowerShell modules are required.

## How to Run

```powershell
pwsh.exe -ExecutionPolicy Bypass -File .\VCF91-Certificate-Inventory-CSR-Generator-v2.7.ps1
```

Recommended operator workflow:

1. Enter **Token Endpoint** and **Client ID**, or load token metadata using **Load Token.txt**.
2. Enter the **API Token**.
3. Enter the **VCF Operations FQDN**.
4. Click **Test Connection**.
5. Click **Pull Inventory**.
6. Review the TLS certificate inventory.
7. Click **Generate csrrequest.csv**.
8. Complete the organization, organizational unit, country, state, locality, email, and key-size fields.
9. Click **Load completed csrrequest.csv**.
10. Correct any row reported as invalid.
11. Click **Request CSR for every CSV row**.
12. Wait for all workflows to complete.
13. Click **Download all generated CSRs**.
14. Select the destination folder.
15. Validate the downloaded CSR files before submitting them to the certificate authority.

## Main UI Sections

### VCF Operations and VCF SSO API Token

Contains:

- Token Endpoint,
- API Token,
- Load Token.txt,
- Client ID,
- VCF Operations FQDN,
- Test Connection.

### TLS Certificate Inventory

Displays one eligible certificate row per node or VIP and provides:

- **Pull Inventory**
- **Generate csrrequest.csv**

### Request CSRs from completed CSV

Provides:

- **Load completed csrrequest.csv**
- **Request CSR for every CSV row**
- **Download all generated CSRs**

The grid displays each row's FQDN, appliance type, common name, workflow status, detail, and output path.

### Run Log

Shows live authentication, inventory, workflow, download, warning, and failure information. The same information is retained in the timestamped run log.

## Output Files

Each run creates a timestamped folder:

```text
VCF91-Certificate-CSR-Run-yyyyMMdd-HHmmss
```

Typical files include:

```text
CertificateCSR-yyyyMMdd-HHmmss.log
001-<fqdn>-csr-request.json
001-<fqdn>-csr-response.json
001-<fqdn>-csr-workflow-completed.json
CSR-Request-Results-yyyyMMdd-HHmmss.csv
```

Downloaded CSR files are written to the folder selected by the operator:

```text
<fqdn>.csr
```

## Troubleshooting

### Token exchange fails

- Confirm the token endpoint and Client ID.
- Confirm the API token has not expired or been revoked.
- Verify network connectivity and DNS resolution to the VCF SSO endpoint.
- Review the run log for the returned HTTP status and API detail.

### Inventory is empty

- Verify VCF Operations connectivity and authorization.
- Confirm the account has certificate-management privileges.
- Check whether the inventory API returned records filtered out as ESXi entries.

### A CSV row is invalid

- Complete all required CSR subject fields.
- Confirm the country value is a two-character code.
- Confirm the key size is supported.
- Confirm DNS SANs and IP SANs use the expected comma-separated format.

### CSR workflow remains INPROGRESS

- The tool waits up to 15 minutes.
- Review VCF Operations tasks and the run log.
- Query the recorded request ID through `/suite-api/api/workflows/requests/{requestId}`.

### CSR workflow fails

- Review the failure state and `errorCause` captured in the log.
- Validate the certificate resource key, common name, SAN values, and component health.
- Correct the source CSV and submit a new request.

### Download reports no generated CSR

- Confirm the generation workflow completed.
- Confirm the common name exactly matches the generated CSR record.
- Query the Step 4 API manually with the same `commonName` filter.

### Downloaded CSR is rejected by the CA

- Confirm the PEM begins with `-----BEGIN CERTIFICATE REQUEST-----` and ends with `-----END CERTIFICATE REQUEST-----`.
- Inspect the CSR with an approved certificate utility.
- Confirm the subject and SAN values match the intended endpoint.

## Security Notes

- Treat API tokens as secrets.
- Restrict access to token files.
- Token values are held in memory and are not intentionally logged.
- Run folders contain infrastructure names, IP addresses, request IDs, API responses, and certificate metadata.
- Protect generated CSV, JSON, log, and CSR files with appropriate filesystem permissions.
- Review generated CSRs before submission to a certificate authority.
- Remove obsolete CSR and token artifacts according to organizational retention policy.

## Version History

### v2.7

- Adopted the common dark/black operational UI theme.
- Removed the duplicate in-window title.
- Corrected inventory and CSR grid readability.
- Reorganized authentication and VCF Operations fields.
- Changed `Client ID (optional)` to `Client ID`.

### v2.6

- Corrected PEM line generation so downloaded files contain Base64 CSR content rather than `System.Object[]`.

### v2.5

- Added Step 4 CSR retrieval by `commonName`.
- Added exact `certificateSignatureInfo` parsing.
- Added destination selection and FQDN-based filenames.

### v2.3

- Added workflow polling through `/suite-api/api/workflows/requests/{requestId}`.
- Corrected the CSR SAN payload to use nested `subjectAltNames.dns` and `subjectAltNames.ip`.

## License

Internal use. Review and adapt the script according to organizational security, change-management, and certificate-governance requirements.

