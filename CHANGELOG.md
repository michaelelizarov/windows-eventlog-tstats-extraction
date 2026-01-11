# Changelog

All notable changes to this project will be documented in this file.

## [2.0.0] - 2026-01-11

### Added

This release expands the project from Sysmon-only to comprehensive Windows event log support, including Security, PowerShell, and System events.

**Windows Security Event Support (60+ new fields):**

Account and Subject Fields include SecurityID, AccountName, AccountDomain, LogonID, and LogonType. Process Creation Fields for EventIDs 4688 and 4689 include NewProcessName, NewProcessID, CreatorProcessName, CreatorProcessID, ProcessCommandLine, TokenElevationType, and MandatoryLabel. Logon Fields for EventIDs 4624, 4625, 4634, and 4648 include LogonProcess, AuthenticationPackage, FailureReason, Status, SubStatus, ImpersonationLevel, TargetUserName, TargetDomainName, SourceNetworkAddress, and WorkstationName. Object Access Fields for EventIDs 4663 and 4656 include ObjectName, ObjectType, ObjectServer, HandleID, AccessMask, and Accesses. Service Fields for EventID 4697 include ServiceName, ServiceFileName, ServiceType, and ServiceAccount. Firewall/WFP Fields for EventIDs 5152, 5156, 5157, and 5158 include ApplicationName, Direction, WFPSourceAddress, WFPDestAddress, WFPDestPort, and WFPProtocol. Share Access Fields for EventIDs 5140, 5142 through 5145 include ShareName, SharePath, and RelativeTargetName. Device Fields for EventIDs 6416, 6419 through 6422 include DeviceID, DeviceName, and ClassName. Kerberos Fields for EventIDs 4768, 4769, 4771, and 4776 include TicketOptions, TicketEncryptionType, ClientAddress, ClientPort, ResultCode, and PreAuthType.

**PowerShell Event Support (15+ new fields):**

Script Block Fields for EventID 4104 include ScriptBlockID, RunspaceID, and ScriptPath. Pipeline Execution Fields for EventID 4103 include CommandName, CommandType, ScriptName, CommandPath, SequenceNumber, PSHostName, HostVersion, HostId, HostApplication, EngineVersion, RunspaceId, PipelineId, PSUser, and ConnectedUser.

**System Event Support (10+ new fields):**

Service Control Manager Fields for EventIDs 7034, 7035, 7036, 7040, and 7045 include SysServiceName, ServiceState, OldStartType, NewStartType, SysServiceAccount, and SysServiceFileName. Kernel/Bugcheck Fields for EventIDs 41, 1001, and 6008 include BugCheckCode and StopError. Disk/Storage Fields include Device and Driver. User Profile Fields include ProfileUser.

**Deployment Scripts:**

Added deploy_heavy_forwarder.sh for automated Heavy Forwarder configuration deployment. Added deploy_search_head.sh for automated Search Head fields.conf deployment. Scripts include automatic backup, configuration validation, and service restart functionality.

### Changed

The transforms.conf now contains 100+ extraction stanzas covering all four event sourcetypes. The props.conf includes separate configurations for WinEventLog:Microsoft-Windows-Sysmon/Operational, WinEventLog:Security, WinEventLog:Microsoft-Windows-PowerShell/Operational, and WinEventLog:System. The fields.conf has been expanded to include 120+ indexed field declarations. Documentation has been updated with comprehensive usage examples for all event types.

### Fixed

Resolved issue where conflicting Splunk Technology Add-ons could override HEC token sourcetype settings. Added troubleshooting guidance for identifying and resolving TA conflicts.

## [1.0.0] - Initial Release

### Added

Initial release providing index-time field extraction for 50+ Sysmon fields with support for all major Sysmon Event IDs 1 through 26.

**Core Features:**

syslog-ng configuration for JSON unwrapping and escape sequence handling including backslash, quote, newline, and tab processing. Field boundary detection pattern for full value capture including paths with spaces. Multi-level escape handling with repeated backslash substitution for nested escaping. Message field support with LOOKAHEAD = 65535 for full Sysmon message capture. Custom field support for environment-specific fields such as office, syslog_source_ip, and syslog_dest_port.

**Supported Sysmon Events:**

EventID 1 for Process Create, EventID 2 for File creation time changed, EventID 3 for Network connection, EventID 5 for Process terminated, EventID 6 for Driver loaded, EventID 7 for Image loaded, EventID 8 for CreateRemoteThread, EventID 9 for RawAccessRead, EventID 10 for ProcessAccess, EventID 11 for FileCreate, EventID 12 for RegistryEvent Object create/delete, EventID 13 for RegistryEvent Value Set, EventID 14 for RegistryEvent Key and Value Rename, EventID 15 for FileCreateStreamHash, EventID 17 for PipeEvent Pipe Created, EventID 18 for PipeEvent Pipe Connected, EventID 19 for WmiEvent WmiEventFilter, EventID 20 for WmiEvent WmiEventConsumer, EventID 21 for WmiEvent WmiEventConsumerToFilter, EventID 22 for DNSEvent DNS query, EventID 23 for FileDelete File Delete archived, EventID 24 for ClipboardChange, EventID 25 for ProcessTampering, and EventID 26 for FileDeleteDetected.

### Known Limitations

Index-time extraction only applies to new data ingested after deployment. The Message field requires LOOKAHEAD = 65535 for full capture due to its length.
