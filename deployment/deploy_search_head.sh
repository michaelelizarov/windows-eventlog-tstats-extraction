#!/bin/bash
# =============================================================================
# WINDOWS EVENT LOG INDEX-TIME FIELD EXTRACTION - SEARCH HEAD DEPLOYMENT
# Deploy fields.conf to enable tstats queries
# =============================================================================

set -e

SPLUNK_HOME="/opt/splunk"
BACKUP_DATE=$(date +%Y%m%d_%H%M%S)

echo "=========================================="
echo "Search Head fields.conf Deployment"
echo "=========================================="
echo ""

# =============================================================================
# STEP 1: Backup existing configuration
# =============================================================================
echo "[STEP 1] Backing up existing configuration..."

if [ -f "$SPLUNK_HOME/etc/system/local/fields.conf" ]; then
    cp "$SPLUNK_HOME/etc/system/local/fields.conf" "$SPLUNK_HOME/etc/system/local/fields.conf.bak.$BACKUP_DATE"
    echo "  - Backed up fields.conf"
else
    echo "  - No existing fields.conf found"
fi

echo ""

# =============================================================================
# STEP 2: Deploy fields.conf
# =============================================================================
echo "[STEP 2] Deploying fields.conf..."
cat > "$SPLUNK_HOME/etc/system/local/fields.conf" << 'EOF'
# =============================================================================
# WINDOWS EVENT LOG INDEXED FIELDS DECLARATION
# Supports: Sysmon, Security, PowerShell, System
# =============================================================================

[AgentDevice]
INDEXED = true

[AgentLogFile]
INDEXED = true

[PluginVersion]
INDEXED = true

[Source]
INDEXED = true

[Computer]
INDEXED = true

[OriginatingComputer]
INDEXED = true

[Domain]
INDEXED = true

[EventID]
INDEXED = true

[EventIDCode]
INDEXED = true

[EventCategory]
INDEXED = true

[RecordNumber]
INDEXED = true

[TimeGenerated]
INDEXED = true

[TimeWritten]
INDEXED = true

[Level]
INDEXED = true

[Keywords]
INDEXED = true

[Task]
INDEXED = true

[Opcode]
INDEXED = true

[Message]
INDEXED = true

[ProcessGuid]
INDEXED = true

[ProcessId]
INDEXED = true

[Image]
INDEXED = true

[CommandLine]
INDEXED = true

[CurrentDirectory]
INDEXED = true

[ParentProcessGuid]
INDEXED = true

[ParentProcessId]
INDEXED = true

[ParentImage]
INDEXED = true

[ParentCommandLine]
INDEXED = true

[User]
INDEXED = true

[ParentUser]
INDEXED = true

[SourceUser]
INDEXED = true

[TargetUser]
INDEXED = true

[LogonGuid]
INDEXED = true

[LogonId]
INDEXED = true

[TerminalSessionId]
INDEXED = true

[IntegrityLevel]
INDEXED = true

[FileVersion]
INDEXED = true

[Description]
INDEXED = true

[Product]
INDEXED = true

[Company]
INDEXED = true

[OriginalFileName]
INDEXED = true

[Hashes]
INDEXED = true

[Hash]
INDEXED = true

[Signature]
INDEXED = true

[SignatureStatus]
INDEXED = true

[Signed]
INDEXED = true

[TargetFilename]
INDEXED = true

[CreationUtcTime]
INDEXED = true

[PreviousCreationUtcTime]
INDEXED = true

[IsExecutable]
INDEXED = true

[Archived]
INDEXED = true

[ImageLoaded]
INDEXED = true

[SourceProcessGuid]
INDEXED = true

[SourceProcessGUID]
INDEXED = true

[SourceProcessId]
INDEXED = true

[SourceThreadId]
INDEXED = true

[SourceImage]
INDEXED = true

[TargetProcessGuid]
INDEXED = true

[TargetProcessGUID]
INDEXED = true

[TargetProcessId]
INDEXED = true

[TargetImage]
INDEXED = true

[GrantedAccess]
INDEXED = true

[CallTrace]
INDEXED = true

[Protocol]
INDEXED = true

[Initiated]
INDEXED = true

[SourceIp]
INDEXED = true

[SourcePort]
INDEXED = true

[SourceHostname]
INDEXED = true

[SourcePortName]
INDEXED = true

[DestinationIp]
INDEXED = true

[DestinationPort]
INDEXED = true

[DestinationHostname]
INDEXED = true

[DestinationPortName]
INDEXED = true

[DestinationIsIpv6]
INDEXED = true

[TargetObject]
INDEXED = true

[Details]
INDEXED = true

[EventType]
INDEXED = true

[NewName]
INDEXED = true

[QueryName]
INDEXED = true

[QueryStatus]
INDEXED = true

[QueryResults]
INDEXED = true

[PipeName]
INDEXED = true

[NewThreadId]
INDEXED = true

[StartAddress]
INDEXED = true

[StartModule]
INDEXED = true

[StartFunction]
INDEXED = true

[EventNamespace]
INDEXED = true

[Name]
INDEXED = true

[Query]
INDEXED = true

[Destination]
INDEXED = true

[Consumer]
INDEXED = true

[Filter]
INDEXED = true

[Contents]
INDEXED = true

[RuleName]
INDEXED = true

[UtcTime]
INDEXED = true

[State]
INDEXED = true

[Version]
INDEXED = true

[SchemaVersion]
INDEXED = true

[SecurityID]
INDEXED = true

[AccountName]
INDEXED = true

[AccountDomain]
INDEXED = true

[LogonID]
INDEXED = true

[LogonType]
INDEXED = true

[NewProcessName]
INDEXED = true

[NewProcessID]
INDEXED = true

[CreatorProcessName]
INDEXED = true

[CreatorProcessID]
INDEXED = true

[ProcessCommandLine]
INDEXED = true

[TokenElevationType]
INDEXED = true

[MandatoryLabel]
INDEXED = true

[ProcessName]
INDEXED = true

[ProcessID]
INDEXED = true

[SourceNetworkAddress]
INDEXED = true

[WorkstationName]
INDEXED = true

[LogonProcess]
INDEXED = true

[AuthenticationPackage]
INDEXED = true

[FailureReason]
INDEXED = true

[Status]
INDEXED = true

[SubStatus]
INDEXED = true

[ImpersonationLevel]
INDEXED = true

[ElevatedToken]
INDEXED = true

[VirtualAccount]
INDEXED = true

[TargetUserName]
INDEXED = true

[TargetDomainName]
INDEXED = true

[ObjectName]
INDEXED = true

[ObjectType]
INDEXED = true

[ObjectServer]
INDEXED = true

[HandleID]
INDEXED = true

[AccessMask]
INDEXED = true

[Accesses]
INDEXED = true

[Privileges]
INDEXED = true

[ServiceName]
INDEXED = true

[ServiceFileName]
INDEXED = true

[ServiceType]
INDEXED = true

[ServiceAccount]
INDEXED = true

[TaskName]
INDEXED = true

[ApplicationName]
INDEXED = true

[Direction]
INDEXED = true

[WFPSourceAddress]
INDEXED = true

[WFPSourcePort]
INDEXED = true

[WFPDestAddress]
INDEXED = true

[WFPDestPort]
INDEXED = true

[WFPProtocol]
INDEXED = true

[LayerName]
INDEXED = true

[FilterRuntimeID]
INDEXED = true

[DeviceID]
INDEXED = true

[DeviceName]
INDEXED = true

[ClassName]
INDEXED = true

[ShareName]
INDEXED = true

[SharePath]
INDEXED = true

[RelativeTargetName]
INDEXED = true

[TicketOptions]
INDEXED = true

[TicketEncryptionType]
INDEXED = true

[ClientAddress]
INDEXED = true

[ClientPort]
INDEXED = true

[ResultCode]
INDEXED = true

[PreAuthType]
INDEXED = true

[ScriptBlockID]
INDEXED = true

[RunspaceID]
INDEXED = true

[ScriptPath]
INDEXED = true

[CommandName]
INDEXED = true

[CommandType]
INDEXED = true

[ScriptName]
INDEXED = true

[CommandPath]
INDEXED = true

[SequenceNumber]
INDEXED = true

[PSHostName]
INDEXED = true

[HostVersion]
INDEXED = true

[HostId]
INDEXED = true

[HostApplication]
INDEXED = true

[EngineVersion]
INDEXED = true

[RunspaceId]
INDEXED = true

[PipelineId]
INDEXED = true

[PSUser]
INDEXED = true

[ConnectedUser]
INDEXED = true

[SysServiceName]
INDEXED = true

[ServiceState]
INDEXED = true

[OldStartType]
INDEXED = true

[NewStartType]
INDEXED = true

[SysServiceAccount]
INDEXED = true

[SysServiceFileName]
INDEXED = true

[NTPServer]
INDEXED = true

[BugCheckCode]
INDEXED = true

[StopError]
INDEXED = true

[Device]
INDEXED = true

[Driver]
INDEXED = true

[ProfileUser]
INDEXED = true

[office]
INDEXED = true

[syslog_source_ip]
INDEXED = true

[syslog_dest_port]
INDEXED = true
EOF

echo "  - fields.conf deployed"
echo ""

# =============================================================================
# STEP 3: Restart Splunk
# =============================================================================
echo "[STEP 3] Restarting Splunk..."
systemctl restart splunk
sleep 10

if systemctl is-active --quiet splunk; then
    echo "  - Splunk restarted successfully"
else
    echo "  - WARNING: Splunk may not have started correctly"
    echo "  - Check: systemctl status splunk"
fi
echo ""

echo "=========================================="
echo "Search Head Deployment Complete!"
echo "=========================================="
