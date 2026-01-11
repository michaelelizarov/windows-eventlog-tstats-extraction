# Windows Event Log Index-Time Field Extraction for Splunk tstats

Enable high-performance `tstats` queries on Windows event logs ingested via syslog. This solution provides index-time field extraction for Sysmon, Security, PowerShell, and System events, allowing accelerated searches without Data Model Acceleration.

## Overview

This configuration enables index-time field extraction for Windows event logs flowing through the following pipeline:

```mermaid
flowchart LR
    subgraph Sources
        A[Windows Endpoints]
    end
    
    subgraph Collection
        B[SIEM/Collector]
    end
    
    subgraph Processing
        C[syslog-ng<br/>JSON decode<br/>Escape handling]
    end
    
    subgraph Splunk
        D[Heavy Forwarder<br/>transforms.conf<br/>props.conf]
        E[Indexer<br/>tsidx storage]
        F[Search Head<br/>fields.conf]
    end
    
    A -->|Windows Events| B
    B -->|Syslog| C
    C -->|HEC| D
    D -->|Forwarding| E
    E <-->|Search| F
```

## Features

This solution provides index-time extraction of 120+ fields across all major Windows event types, tstats-compatible queries for fast searching without Data Model Acceleration, full field value capture including paths with spaces, JSON escape sequence handling at the syslog-ng level, proper field boundary detection across all event types, and support for Sysmon, Security, PowerShell, and System events.

## Supported Event Types

### Sysmon Events

EventID 1 (Process Create) extracts Image, CommandLine, ParentImage, User, and related fields. EventID 3 (Network Connection) extracts SourceIp, DestinationIp, DestinationPort, and Protocol. EventID 7 (Image Loaded) extracts ImageLoaded, Signature, and SignatureStatus. EventID 10 (Process Access) extracts SourceImage, TargetImage, and GrantedAccess. EventID 11 (File Create) extracts TargetFilename and CreationUtcTime. EventIDs 12, 13, 14 (Registry Events) extract TargetObject and Details. EventID 22 (DNS Query) extracts QueryName and QueryResults. EventIDs 17, 18 (Pipe Events) extract PipeName.

### Windows Security Events

EventID 4624 (Successful Logon) extracts AccountName, LogonType, SourceNetworkAddress, and AuthenticationPackage. EventID 4625 (Failed Logon) extracts AccountName, FailureReason, SourceNetworkAddress, Status, and SubStatus. EventID 4688 (Process Creation) extracts NewProcessName, ProcessCommandLine, CreatorProcessName, and TokenElevationType. EventID 4697 (Service Installed) extracts ServiceName, ServiceFileName, and ServiceAccount. EventIDs 4768, 4769 (Kerberos) extract ClientAddress, TicketOptions, and TicketEncryptionType. EventIDs 5140, 5145 (Share Access) extract ShareName, SharePath, and RelativeTargetName. EventID 5156 (WFP Connection) extracts ApplicationName, WFPDestAddress, WFPDestPort, and Direction. EventID 6416 (External Device) extracts DeviceID, DeviceName, and ClassName.

### PowerShell Events

EventID 4104 (Script Block) extracts ScriptBlockID, RunspaceID, and ScriptPath. EventID 4103 (Pipeline Execution) extracts CommandName, CommandType, HostApplication, and EngineVersion.

### System Events

EventIDs 7034-7045 (Service Control Manager) extract SysServiceName, ServiceState, and SysServiceFileName. EventIDs 41, 1001, 6008 (Kernel/Bugcheck) extract BugCheckCode and StopError. EventIDs 7, 11, 15 (Disk/Storage) extract Device and Driver.

## Prerequisites

The solution requires a Splunk Heavy Forwarder, Splunk Indexer(s), Splunk Search Head(s), syslog-ng for JSON unwrapping and escape sequence handling, and HEC (HTTP Event Collector) enabled on the Heavy Forwarder.

## Installation

### Quick Start with Deployment Scripts

Upload the deployment package to your Heavy Forwarder and run the deployment script. Navigate to the deployment directory, make the script executable, and execute it. The script will backup existing configurations, deploy transforms.conf and props.conf, validate the configuration, and restart Splunk.

On Search Heads, run the search head deployment script to deploy fields.conf and enable tstats field queries.

### Manual Installation

#### Step 1: Configure HEC Tokens

Create HEC tokens for each log type with the following sourcetypes:

| Log Type | Sourcetype |
|----------|------------|
| Sysmon | `WinEventLog:Microsoft-Windows-Sysmon/Operational` |
| Security | `WinEventLog:Security` |
| PowerShell | `WinEventLog:Microsoft-Windows-PowerShell/Operational` |
| System | `WinEventLog:System` |

#### Step 2: Deploy to Heavy Forwarder

Copy transforms.conf and props.conf from the splunk directory to $SPLUNK_HOME/etc/system/local/ on your Heavy Forwarder. Validate the configuration using btool check, then restart Splunk.

#### Step 3: Deploy to Search Heads

Copy fields.conf from the splunk directory to $SPLUNK_HOME/etc/system/local/ on all Search Heads, then restart Splunk.

#### Step 4: Configure syslog-ng

Deploy the syslog-ng configuration template to your syslog-ng server. Update HEC tokens in the configuration file, validate the syntax, and restart syslog-ng.

## Usage Examples

### Sysmon Queries

Process Creation Analysis queries Sysmon EventID 1 to count events by Image and User, retrieving the latest CommandLine and ParentImage values:

```spl
| tstats count latest(CommandLine) as CommandLine latest(ParentImage) as ParentImage 
    where index=<your_index> sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=1 
    by Image, User
| sort -count
```

Network Connections by Process queries EventID 3 to analyze outbound connections:

```spl
| tstats count 
    where index=<your_index> sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=3 
    by Image, DestinationIp, DestinationPort
| sort -count
```

DNS Query Analysis queries EventID 22 to review DNS lookups:

```spl
| tstats count latest(QueryResults) as Results 
    where index=<your_index> sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=22 
    by Image, QueryName
| sort -count
```

### Security Queries

Failed Logon Analysis queries EventID 4625 to identify failed authentication attempts:

```spl
| tstats count latest(FailureReason) as Reason 
    where index=<your_index> sourcetype="WinEventLog:Security" EventID=4625 
    by AccountName, SourceNetworkAddress
| sort -count
```

Successful Logons by Type queries EventID 4624 to analyze authentication patterns:

```spl
| tstats count latest(SourceNetworkAddress) as SourceIP 
    where index=<your_index> sourcetype="WinEventLog:Security" EventID=4624 
    by AccountName, LogonType
| sort -count
```

Process Creation from Security Log queries EventID 4688 to analyze process execution:

```spl
| tstats count latest(ProcessCommandLine) as CommandLine latest(CreatorProcessName) as ParentProcess 
    where index=<your_index> sourcetype="WinEventLog:Security" EventID=4688 
    by NewProcessName, AccountName
| sort -count
```

### PowerShell Queries

PowerShell Command Execution queries EventID 4103 to track PowerShell activity:

```spl
| tstats count 
    where index=<your_index> sourcetype="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventID=4103 
    by CommandName, PSUser
| sort -count
```

### System Queries

Service State Changes queries System log events to monitor service activity:

```spl
| tstats count 
    where index=<your_index> sourcetype="WinEventLog:System" 
    by EventID, SysServiceName, ServiceState
| sort -count
```

## How It Works

### Field Boundary Detection

The key to extracting full field values including those with spaces is the field boundary detection pattern. For Sysmon events, the pattern matches the field name followed by a colon, captures everything including spaces using a non-greedy match, and stops at the next field name indicated by an uppercase letter followed by letters and a colon or equals sign.

For Windows Security events which use multiple spaces as delimiters, the pattern accounts for variable whitespace between field names and values.

### Escape Sequence Handling

syslog-ng processes escape sequences before Splunk ingestion. Quadruple backslashes become double backslashes, double backslashes become single backslashes, escaped quotes become regular quotes, and escaped newlines and tabs are removed or converted to spaces.

## Known Limitations

Index-time extraction only applies to events ingested after configuration deployment. Historical data will not have indexed fields and will retain their original sourcetype assignments.

The Message field contains the full event description and requires LOOKAHEAD = 65535 for complete capture due to its length.

## Troubleshooting

### Conflicting Splunk Apps

If events arrive with incorrect sourcetypes despite proper HEC configuration, check for conflicting Technology Add-ons (TAs) in $SPLUNK_HOME/etc/apps/ that may override sourcetype settings. Remove or disable conflicting apps and restart Splunk.

### Verify Configuration Loading

Use btool to verify transforms are loading correctly for each sourcetype. Check both the transforms list and props list for each Windows event log sourcetype.

### Verify HEC Token Configuration

List all HEC tokens and verify each has the correct sourcetype configured. Use btool inputs list to see the effective configuration including which file each setting comes from.

### Verify Field Extraction

Run tstats queries with a short time range to confirm fields are being extracted from newly ingested events.

### Check syslog-ng

Validate syslog-ng syntax, check service status, and review logs for any errors in the processing pipeline.

## File Structure

The repository contains a README file, LICENSE, CHANGELOG, and gitignore at the root level. The splunk directory contains transforms.conf with index-time field extraction rules, props.conf with sourcetype configurations, and fields.conf with search-time indexed field declarations. The syslog-ng directory contains a configuration template for JSON unwrapping and escape handling. The deployment directory contains shell scripts for Heavy Forwarder and Search Head deployment along with deployment documentation.

## Contributing

Fork the repository, create a feature branch, test changes in a non-production environment, and submit a pull request.

## License

MIT License - See LICENSE file for details.

## Acknowledgments

This project builds on Microsoft Sysmon documentation, Microsoft Windows Security Event documentation, Splunk documentation on index-time field extraction, and syslog-ng documentation.
