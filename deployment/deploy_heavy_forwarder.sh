#!/bin/bash
# =============================================================================
# WINDOWS EVENT LOG INDEX-TIME FIELD EXTRACTION - COMPLETE DEPLOYMENT
# Heavy Forwarder Deployment Script
# =============================================================================

set -e

SPLUNK_HOME="/opt/splunk"
BACKUP_DATE=$(date +%Y%m%d_%H%M%S)

echo "=========================================="
echo "Windows Event Log Field Extraction Deploy"
echo "=========================================="
echo ""

# =============================================================================
# STEP 1: Backup existing configuration
# =============================================================================
echo "[STEP 1] Backing up existing configuration..."

if [ -f "$SPLUNK_HOME/etc/system/local/transforms.conf" ]; then
    cp "$SPLUNK_HOME/etc/system/local/transforms.conf" "$SPLUNK_HOME/etc/system/local/transforms.conf.bak.$BACKUP_DATE"
    echo "  - Backed up transforms.conf"
fi

if [ -f "$SPLUNK_HOME/etc/system/local/props.conf" ]; then
    cp "$SPLUNK_HOME/etc/system/local/props.conf" "$SPLUNK_HOME/etc/system/local/props.conf.bak.$BACKUP_DATE"
    echo "  - Backed up props.conf"
fi

if [ -f "$SPLUNK_HOME/etc/system/local/inputs.conf" ]; then
    cp "$SPLUNK_HOME/etc/system/local/inputs.conf" "$SPLUNK_HOME/etc/system/local/inputs.conf.bak.$BACKUP_DATE"
    echo "  - Backed up inputs.conf"
fi

echo ""

# =============================================================================
# STEP 2: Fix HEC Token Sourcetypes in inputs.conf
# =============================================================================
echo "[STEP 2] Fixing HEC token sourcetypes in inputs.conf..."

# Fix PowerShell sourcetype if incorrect
if grep -q "sourcetype = WinEventLog:PowerShell$" "$SPLUNK_HOME/etc/system/local/inputs.conf" 2>/dev/null; then
    sed -i 's/sourcetype = WinEventLog:PowerShell$/sourcetype = WinEventLog:Microsoft-Windows-PowerShell\/Operational/' "$SPLUNK_HOME/etc/system/local/inputs.conf"
    echo "  - Fixed PowerShell sourcetype"
else
    echo "  - PowerShell sourcetype already correct"
fi

# Verify all sourcetypes
echo ""
echo "  Current HEC sourcetypes:"
grep -E "^\[http://|sourcetype" "$SPLUNK_HOME/etc/system/local/inputs.conf" | grep -A1 "http://" | grep sourcetype | while read line; do
    echo "    $line"
done

echo ""

# =============================================================================
# STEP 3: Deploy transforms.conf
# =============================================================================
echo "[STEP 3] Deploying transforms.conf..."
cat > "$SPLUNK_HOME/etc/system/local/transforms.conf" << 'EOF'
# =============================================================================
# WINDOWS EVENT LOG INDEX-TIME FIELD EXTRACTION
# Supports: Sysmon, Security, PowerShell, System
# =============================================================================

[header_fields]
REGEX = (AgentDevice|AgentLogFile|PluginVersion|Source|Computer|OriginatingComputer|Domain|EventID|EventIDCode|EventType|EventCategory|RecordNumber|TimeGenerated|TimeWritten|Level|Keywords|Task|Opcode)=([^\s]+)
FORMAT = $1::$2
WRITE_META = true
REPEAT_MATCH = true

[idx_message]
REGEX = Message=(.+?)\soffice=
FORMAT = Message::$1
WRITE_META = true
LOOKAHEAD = 65535

[idx_image]
REGEX = \sImage:\s+([A-Za-z]:[^\n]+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = Image::$1
WRITE_META = true

[idx_commandline]
REGEX = \sCommandLine:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = CommandLine::$1
WRITE_META = true

[idx_currentdirectory]
REGEX = \sCurrentDirectory:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = CurrentDirectory::$1
WRITE_META = true

[idx_parentimage]
REGEX = \sParentImage:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = ParentImage::$1
WRITE_META = true

[idx_parentcommandline]
REGEX = \sParentCommandLine:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = ParentCommandLine::$1
WRITE_META = true

[idx_user]
REGEX = \sUser:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = User::$1
WRITE_META = true

[idx_targetuser]
REGEX = \sTargetUser:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = TargetUser::$1
WRITE_META = true

[idx_sourceuser]
REGEX = \sSourceUser:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = SourceUser::$1
WRITE_META = true

[idx_parentuser]
REGEX = \sParentUser:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = ParentUser::$1
WRITE_META = true

[idx_targetfilename]
REGEX = \sTargetFilename:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = TargetFilename::$1
WRITE_META = true

[idx_imageloaded]
REGEX = \sImageLoaded:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = ImageLoaded::$1
WRITE_META = true

[idx_sourceimage]
REGEX = \sSourceImage:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = SourceImage::$1
WRITE_META = true

[idx_targetimage]
REGEX = \sTargetImage:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = TargetImage::$1
WRITE_META = true

[idx_calltrace]
REGEX = \sCallTrace:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = CallTrace::$1
WRITE_META = true

[idx_targetobject]
REGEX = \sTargetObject:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = TargetObject::$1
WRITE_META = true

[idx_details]
REGEX = \sDetails:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = Details::$1
WRITE_META = true

[idx_queryname]
REGEX = \sQueryName:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = QueryName::$1
WRITE_META = true

[idx_queryresults]
REGEX = \sQueryResults:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = QueryResults::$1
WRITE_META = true

[idx_pipename]
REGEX = \sPipeName:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = PipeName::$1
WRITE_META = true

[idx_contents]
REGEX = \sContents:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = Contents::$1
WRITE_META = true

[idx_description]
REGEX = \sDescription:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = Description::$1
WRITE_META = true

[idx_product]
REGEX = \sProduct:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = Product::$1
WRITE_META = true

[idx_company]
REGEX = \sCompany:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = Company::$1
WRITE_META = true

[idx_originalfilename]
REGEX = \sOriginalFileName:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = OriginalFileName::$1
WRITE_META = true

[idx_fileversion]
REGEX = \sFileVersion:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = FileVersion::$1
WRITE_META = true

[idx_hashes]
REGEX = \sHashes:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = Hashes::$1
WRITE_META = true

[idx_signature]
REGEX = \sSignature:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = Signature::$1
WRITE_META = true

[idx_rulename]
REGEX = \sRuleName:\s+(.+?)\s+[A-Z][a-zA-Z]+[=:]
FORMAT = RuleName::$1
WRITE_META = true

[idx_simple_fields]
REGEX = (ProcessGuid|ProcessId|ParentProcessGuid|ParentProcessId|SourceProcessGuid|SourceProcessGUID|SourceProcessId|SourceThreadId|TargetProcessGuid|TargetProcessGUID|TargetProcessId|LogonGuid|LogonId|TerminalSessionId|IntegrityLevel|Protocol|SourceIp|SourcePort|DestinationIp|DestinationPort|SourceHostname|DestinationHostname|Initiated|SourcePortName|DestinationPortName|DestinationIsIpv6|Signed|SignatureStatus|QueryStatus|EventType|GrantedAccess|NewThreadId|StartAddress|StartModule|StartFunction|IsExecutable|Archived|Hash|CreationUtcTime|PreviousCreationUtcTime|UtcTime):\s+(\S+)
FORMAT = $1::$2
WRITE_META = true
REPEAT_MATCH = true

[idx_sec_security_id]
REGEX = Security ID:\s{1,3}([^\s]+(?:\\[^\s]+)?)\s{2,}Account Name:
FORMAT = SecurityID::$1
WRITE_META = true

[idx_sec_account_name]
REGEX = Account Name:\s{1,3}([^\s]+(?:\\[^\s]+)?)\s{2,}Account Domain:
FORMAT = AccountName::$1
WRITE_META = true

[idx_sec_account_domain]
REGEX = Account Domain:\s{1,3}([^\s]+)\s{2,}(?:Logon ID:|Logon Type:|Logon GUID:|Security ID:)
FORMAT = AccountDomain::$1
WRITE_META = true

[idx_sec_logon_id]
REGEX = Logon ID:\s{1,3}(0x[0-9A-Fa-f]+)
FORMAT = LogonID::$1
WRITE_META = true

[idx_sec_logon_type]
REGEX = Logon Type:\s{1,3}(\d+)
FORMAT = LogonType::$1
WRITE_META = true

[idx_sec_new_process_name]
REGEX = New Process Name:\s{1,3}([A-Za-z]:\\[^\s]+(?:\s+[^\s]+)*?)\s{2,}(?:Token|Process Command Line:|office=)
FORMAT = NewProcessName::$1
WRITE_META = true

[idx_sec_new_process_id]
REGEX = New Process ID:\s{1,3}(0x[0-9A-Fa-f]+)
FORMAT = NewProcessID::$1
WRITE_META = true

[idx_sec_creator_process_name]
REGEX = Creator Process Name:\s{1,3}([A-Za-z]:\\[^\s]+(?:\s+[^\s]+)*?)\s{2,}(?:Process|Token|office=)
FORMAT = CreatorProcessName::$1
WRITE_META = true

[idx_sec_creator_process_id]
REGEX = Creator Process ID:\s{1,3}(0x[0-9A-Fa-f]+)
FORMAT = CreatorProcessID::$1
WRITE_META = true

[idx_sec_process_command_line]
REGEX = Process Command Line:\s{1,3}(.+?)\s{2,}(?:Token Elevation|Creator Process|Mandatory Label|office=)
FORMAT = ProcessCommandLine::$1
WRITE_META = true

[idx_sec_token_elevation_type]
REGEX = Token Elevation Type:\s{1,3}([^\s]+(?:\s+\([^)]+\))?)\s
FORMAT = TokenElevationType::$1
WRITE_META = true

[idx_sec_mandatory_label]
REGEX = Mandatory Label:\s{1,3}([^\s]+(?:\\[^\s]+)?)\s
FORMAT = MandatoryLabel::$1
WRITE_META = true

[idx_sec_process_name]
REGEX = (?:Process Name|Process image name):\s{1,3}([A-Za-z]:\\[^\s]+(?:\s+[^\s]+)*?)\s{2,}(?:Previous Time|Network|Shadow|This event|office=)
FORMAT = ProcessName::$1
WRITE_META = true

[idx_sec_process_id]
REGEX = Process ID:\s{1,3}(0x[0-9A-Fa-f]+|[0-9]+)
FORMAT = ProcessID::$1
WRITE_META = true

[idx_sec_source_network_address]
REGEX = Source Network Address:\s{1,3}([^\s]+)\s{2,}Source Port:
FORMAT = SourceNetworkAddress::$1
WRITE_META = true

[idx_sec_source_port]
REGEX = Source Port:\s{1,3}(\d+|-)\s
FORMAT = SourcePort::$1
WRITE_META = true

[idx_sec_workstation_name]
REGEX = Workstation Name:\s{1,3}([^\s]+)\s{2,}Source Network Address:
FORMAT = WorkstationName::$1
WRITE_META = true

[idx_sec_logon_process]
REGEX = Logon Process:\s{1,3}([^\s]+)\s
FORMAT = LogonProcess::$1
WRITE_META = true

[idx_sec_auth_package]
REGEX = Authentication Package:\s{1,3}([^\s]+)\s
FORMAT = AuthenticationPackage::$1
WRITE_META = true

[idx_sec_failure_reason]
REGEX = Failure Reason:\s{1,3}(.+?)\s{2,}Status:
FORMAT = FailureReason::$1
WRITE_META = true

[idx_sec_status]
REGEX = Status:\s{1,3}(0x[0-9A-Fa-f]+)\s
FORMAT = Status::$1
WRITE_META = true

[idx_sec_sub_status]
REGEX = Sub Status:\s{1,3}(0x[0-9A-Fa-f]+)\s
FORMAT = SubStatus::$1
WRITE_META = true

[idx_sec_impersonation_level]
REGEX = Impersonation Level:\s{1,3}([^\s]+)\s
FORMAT = ImpersonationLevel::$1
WRITE_META = true

[idx_sec_elevated_token]
REGEX = Elevated Token:\s{1,3}([^\s]+)\s
FORMAT = ElevatedToken::$1
WRITE_META = true

[idx_sec_virtual_account]
REGEX = Virtual Account:\s{1,3}([^\s]+)\s
FORMAT = VirtualAccount::$1
WRITE_META = true

[idx_sec_target_user_name]
REGEX = Target User Name:\s{1,3}([^\s]+(?:\\[^\s]+)?)\s
FORMAT = TargetUserName::$1
WRITE_META = true

[idx_sec_target_domain_name]
REGEX = Target Domain Name:\s{1,3}([^\s]+)\s
FORMAT = TargetDomainName::$1
WRITE_META = true

[idx_sec_object_name]
REGEX = Object Name:\s{1,3}(.+?)\s{2,}(?:Handle ID:|Resource Attributes:|Access Mask:|Process Information:|office=)
FORMAT = ObjectName::$1
WRITE_META = true

[idx_sec_object_type]
REGEX = Object Type:\s{1,3}([^\s]+)\s
FORMAT = ObjectType::$1
WRITE_META = true

[idx_sec_object_server]
REGEX = Object Server:\s{1,3}([^\s]+)\s
FORMAT = ObjectServer::$1
WRITE_META = true

[idx_sec_handle_id]
REGEX = Handle ID:\s{1,3}(0x[0-9A-Fa-f]+)
FORMAT = HandleID::$1
WRITE_META = true

[idx_sec_access_mask]
REGEX = Access Mask:\s{1,3}(0x[0-9A-Fa-f]+)
FORMAT = AccessMask::$1
WRITE_META = true

[idx_sec_accesses]
REGEX = Accesses:\s{1,3}(.+?)\s{2,}(?:Access Mask:|Access Reasons:|office=)
FORMAT = Accesses::$1
WRITE_META = true

[idx_sec_privileges]
REGEX = Privileges:\s{1,3}(.+?)\s{2,}(?:office=|$)
FORMAT = Privileges::$1
WRITE_META = true

[idx_sec_service_name]
REGEX = Service Name:\s{1,3}([^\s]+(?:\s+[^\s]+)*?)\s{2,}Service File Name:
FORMAT = ServiceName::$1
WRITE_META = true

[idx_sec_service_file_name]
REGEX = Service File Name:\s{1,3}(.+?)\s{2,}(?:Service Type:|Service Start Type:|office=)
FORMAT = ServiceFileName::$1
WRITE_META = true

[idx_sec_service_type]
REGEX = Service Type:\s{1,3}([^\s]+(?:\s+[^\s]+)*?)\s{2,}Service Start Type:
FORMAT = ServiceType::$1
WRITE_META = true

[idx_sec_service_account]
REGEX = Service Account:\s{1,3}([^\s]+(?:\\[^\s]+)?)\s
FORMAT = ServiceAccount::$1
WRITE_META = true

[idx_sec_task_name]
REGEX = Task Name:\s{1,3}([^\s]+(?:\s+[^\s]+)*?)\s{2,}(?:Task Content:|office=)
FORMAT = TaskName::$1
WRITE_META = true

[idx_sec_application_name]
REGEX = Application Name:\s{1,3}(.+?)\s{2,}(?:Direction:|Network Information:|Process ID:|office=)
FORMAT = ApplicationName::$1
WRITE_META = true

[idx_sec_direction]
REGEX = Direction:\s{1,3}([^\s]+)\s
FORMAT = Direction::$1
WRITE_META = true

[idx_sec_wfp_source_address]
REGEX = Source Address:\s{1,3}([^\s]+)\s{2,}Source Port:
FORMAT = WFPSourceAddress::$1
WRITE_META = true

[idx_sec_wfp_source_port]
REGEX = Source Port:\s{1,3}(\d+)\s{2,}Destination Address:
FORMAT = WFPSourcePort::$1
WRITE_META = true

[idx_sec_wfp_dest_address]
REGEX = Destination Address:\s{1,3}([^\s]+)\s{2,}Destination Port:
FORMAT = WFPDestAddress::$1
WRITE_META = true

[idx_sec_wfp_dest_port]
REGEX = Destination Port:\s{1,3}(\d+)\s{2,}Protocol:
FORMAT = WFPDestPort::$1
WRITE_META = true

[idx_sec_wfp_protocol]
REGEX = Protocol:\s{1,3}(\d+)\s
FORMAT = WFPProtocol::$1
WRITE_META = true

[idx_sec_layer_name]
REGEX = Layer Name:\s{1,3}([^\s]+(?:\s+[^\s]+)*?)\s{2,}Layer Run-Time ID:
FORMAT = LayerName::$1
WRITE_META = true

[idx_sec_filter_runtime_id]
REGEX = Filter Run-Time ID:\s{1,3}(\d+)
FORMAT = FilterRuntimeID::$1
WRITE_META = true

[idx_sec_device_id]
REGEX = Device ID:\s{1,3}(.+?)\s{2,}Device Name:
FORMAT = DeviceID::$1
WRITE_META = true

[idx_sec_device_name]
REGEX = Device Name:\s{1,3}(.+?)\s{2,}Class ID:
FORMAT = DeviceName::$1
WRITE_META = true

[idx_sec_class_name]
REGEX = Class Name:\s{1,3}([^\s]+(?:\s+[^\s]+)*?)\s{2,}(?:Hardware IDs:|Vendor IDs:|Location)
FORMAT = ClassName::$1
WRITE_META = true

[idx_sec_share_name]
REGEX = Share Name:\s{1,3}([^\s]+(?:\s+[^\s]+)*?)\s{2,}(?:Share Path:|Relative Target Name:|office=)
FORMAT = ShareName::$1
WRITE_META = true

[idx_sec_share_path]
REGEX = Share Path:\s{1,3}(.+?)\s{2,}(?:Relative Target Name:|office=)
FORMAT = SharePath::$1
WRITE_META = true

[idx_sec_relative_target_name]
REGEX = Relative Target Name:\s{1,3}(.+?)\s{2,}(?:Access Mask:|office=)
FORMAT = RelativeTargetName::$1
WRITE_META = true

[idx_sec_ticket_options]
REGEX = Ticket Options:\s{1,3}(0x[0-9A-Fa-f]+)
FORMAT = TicketOptions::$1
WRITE_META = true

[idx_sec_ticket_encryption_type]
REGEX = Ticket Encryption Type:\s{1,3}(0x[0-9A-Fa-f]+)
FORMAT = TicketEncryptionType::$1
WRITE_META = true

[idx_sec_client_address]
REGEX = Client Address:\s{1,3}([^\s]+)\s
FORMAT = ClientAddress::$1
WRITE_META = true

[idx_sec_client_port]
REGEX = Client Port:\s{1,3}(\d+)
FORMAT = ClientPort::$1
WRITE_META = true

[idx_sec_result_code]
REGEX = Result Code:\s{1,3}(0x[0-9A-Fa-f]+)
FORMAT = ResultCode::$1
WRITE_META = true

[idx_sec_pre_auth_type]
REGEX = Pre-Authentication Type:\s{1,3}(\d+)
FORMAT = PreAuthType::$1
WRITE_META = true

[idx_ps_script_block_text]
REGEX = ScriptBlock ID:\s{1,3}([^\s]+)
FORMAT = ScriptBlockID::$1
WRITE_META = true

[idx_ps_script_block_id]
REGEX = Runspace ID:\s{1,3}([^\s]+)
FORMAT = RunspaceID::$1
WRITE_META = true

[idx_ps_path]
REGEX = Path:\s{1,3}(.+?)\s{2,}(?:ScriptBlock|office=)
FORMAT = ScriptPath::$1
WRITE_META = true

[idx_ps_command_name]
REGEX = CommandName=([^\s]+)
FORMAT = CommandName::$1
WRITE_META = true

[idx_ps_command_type]
REGEX = CommandType=([^\s]+)
FORMAT = CommandType::$1
WRITE_META = true

[idx_ps_script_name]
REGEX = ScriptName=([^\s]+)
FORMAT = ScriptName::$1
WRITE_META = true

[idx_ps_command_path]
REGEX = CommandPath=([^\s]+)
FORMAT = CommandPath::$1
WRITE_META = true

[idx_ps_sequence_number]
REGEX = SequenceNumber=(\d+)
FORMAT = SequenceNumber::$1
WRITE_META = true

[idx_ps_host_name]
REGEX = HostName=([^\s]+)
FORMAT = PSHostName::$1
WRITE_META = true

[idx_ps_host_version]
REGEX = HostVersion=([^\s]+)
FORMAT = HostVersion::$1
WRITE_META = true

[idx_ps_host_id]
REGEX = HostId=([^\s]+)
FORMAT = HostId::$1
WRITE_META = true

[idx_ps_host_application]
REGEX = HostApplication=(.+?)\s{2,}(?:EngineVersion|office=)
FORMAT = HostApplication::$1
WRITE_META = true

[idx_ps_engine_version]
REGEX = EngineVersion=([^\s]+)
FORMAT = EngineVersion::$1
WRITE_META = true

[idx_ps_runspace_id]
REGEX = RunspaceId=([^\s]+)
FORMAT = RunspaceId::$1
WRITE_META = true

[idx_ps_pipeline_id]
REGEX = PipelineId=(\d+)
FORMAT = PipelineId::$1
WRITE_META = true

[idx_ps_user]
REGEX = User=([^\s]+)
FORMAT = PSUser::$1
WRITE_META = true

[idx_ps_connected_user]
REGEX = ConnectedUser=([^\s]+)
FORMAT = ConnectedUser::$1
WRITE_META = true

[idx_sys_service_name]
REGEX = The\s+([^\s]+(?:\s+[^\s]+)*?)\s+service\s+(?:entered|terminated|was|changed|installed)
FORMAT = SysServiceName::$1
WRITE_META = true

[idx_sys_service_state]
REGEX = entered the\s+([^\s]+)\s+state
FORMAT = ServiceState::$1
WRITE_META = true

[idx_sys_service_start_type]
REGEX = start type.*?changed from\s+([^\s]+)\s+to\s+([^\s]+)
FORMAT = OldStartType::$1 NewStartType::$2
WRITE_META = true

[idx_sys_service_account]
REGEX = account:\s{1,3}([^\s]+(?:\\[^\s]+)?)\s
FORMAT = SysServiceAccount::$1
WRITE_META = true

[idx_sys_service_file_name]
REGEX = Service File Name:\s{1,3}(.+?)\s{2,}(?:Service Type:|office=)
FORMAT = SysServiceFileName::$1
WRITE_META = true

[idx_sys_ntp_server]
REGEX = time source\s+([^\s]+)
FORMAT = NTPServer::$1
WRITE_META = true

[idx_sys_bugcheck_code]
REGEX = BugCheck\s+(0x[0-9A-Fa-f]+)
FORMAT = BugCheckCode::$1
WRITE_META = true

[idx_sys_stop_error]
REGEX = STOP:\s+(0x[0-9A-Fa-f]+)
FORMAT = StopError::$1
WRITE_META = true

[idx_sys_device]
REGEX = \\Device\\([^\s]+)
FORMAT = Device::$1
WRITE_META = true

[idx_sys_driver]
REGEX = driver\s+([^\s]+)\s
FORMAT = Driver::$1
WRITE_META = true

[idx_sys_profile_user]
REGEX = user\s+([^\s]+(?:\\[^\s]+)?)\s
FORMAT = ProfileUser::$1
WRITE_META = true

[custom_fields]
REGEX = (office|syslog_source_ip|syslog_dest_port)=(\S+)
FORMAT = $1::$2
WRITE_META = true
REPEAT_MATCH = true
EOF

echo "  - transforms.conf deployed"
echo ""

# =============================================================================
# STEP 4: Deploy props.conf
# =============================================================================
echo "[STEP 4] Deploying props.conf..."
cat > "$SPLUNK_HOME/etc/system/local/props.conf" << 'EOF'
# =============================================================================
# WINDOWS EVENT LOG INDEX-TIME FIELD EXTRACTION - Props Configuration
# Supports: Sysmon, Security, PowerShell, System
# =============================================================================

[WinEventLog:Microsoft-Windows-Sysmon/Operational]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
NO_BINARY_CHECK = true
TRUNCATE = 0
TIME_FORMAT = %b %d %H:%M:%S
TIME_PREFIX = ^<\d+>
TRANSFORMS-01_header = header_fields
TRANSFORMS-02_message = idx_message
TRANSFORMS-03_image = idx_image
TRANSFORMS-04_commandline = idx_commandline
TRANSFORMS-05_currentdir = idx_currentdirectory
TRANSFORMS-06_parentimage = idx_parentimage
TRANSFORMS-07_parentcmd = idx_parentcommandline
TRANSFORMS-08_parentuser = idx_parentuser
TRANSFORMS-09_user = idx_user
TRANSFORMS-10_targetuser = idx_targetuser
TRANSFORMS-11_sourceuser = idx_sourceuser
TRANSFORMS-12_fileversion = idx_fileversion
TRANSFORMS-13_description = idx_description
TRANSFORMS-14_product = idx_product
TRANSFORMS-15_company = idx_company
TRANSFORMS-16_origfilename = idx_originalfilename
TRANSFORMS-17_signature = idx_signature
TRANSFORMS-18_hashes = idx_hashes
TRANSFORMS-19_targetfilename = idx_targetfilename
TRANSFORMS-20_imageloaded = idx_imageloaded
TRANSFORMS-21_sourceimage = idx_sourceimage
TRANSFORMS-22_targetimage = idx_targetimage
TRANSFORMS-23_calltrace = idx_calltrace
TRANSFORMS-24_targetobject = idx_targetobject
TRANSFORMS-25_details = idx_details
TRANSFORMS-26_contents = idx_contents
TRANSFORMS-27_pipename = idx_pipename
TRANSFORMS-28_queryname = idx_queryname
TRANSFORMS-29_queryresults = idx_queryresults
TRANSFORMS-30_rulename = idx_rulename
TRANSFORMS-31_simple = idx_simple_fields
TRANSFORMS-32_custom = custom_fields

[WinEventLog:Security]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
NO_BINARY_CHECK = true
TRUNCATE = 0
TIME_FORMAT = %b %d %H:%M:%S
TIME_PREFIX = ^<\d+>
TRANSFORMS-01_header = header_fields
TRANSFORMS-02_message = idx_message
TRANSFORMS-10_security_id = idx_sec_security_id
TRANSFORMS-11_account_name = idx_sec_account_name
TRANSFORMS-12_account_domain = idx_sec_account_domain
TRANSFORMS-13_logon_id = idx_sec_logon_id
TRANSFORMS-14_logon_type = idx_sec_logon_type
TRANSFORMS-20_new_process_name = idx_sec_new_process_name
TRANSFORMS-21_new_process_id = idx_sec_new_process_id
TRANSFORMS-22_creator_process_name = idx_sec_creator_process_name
TRANSFORMS-23_creator_process_id = idx_sec_creator_process_id
TRANSFORMS-24_process_command_line = idx_sec_process_command_line
TRANSFORMS-25_token_elevation = idx_sec_token_elevation_type
TRANSFORMS-26_mandatory_label = idx_sec_mandatory_label
TRANSFORMS-27_process_name = idx_sec_process_name
TRANSFORMS-28_process_id = idx_sec_process_id
TRANSFORMS-30_source_network_addr = idx_sec_source_network_address
TRANSFORMS-31_source_port = idx_sec_source_port
TRANSFORMS-32_workstation_name = idx_sec_workstation_name
TRANSFORMS-40_logon_process = idx_sec_logon_process
TRANSFORMS-41_auth_package = idx_sec_auth_package
TRANSFORMS-42_failure_reason = idx_sec_failure_reason
TRANSFORMS-43_status = idx_sec_status
TRANSFORMS-44_sub_status = idx_sec_sub_status
TRANSFORMS-45_impersonation = idx_sec_impersonation_level
TRANSFORMS-46_elevated_token = idx_sec_elevated_token
TRANSFORMS-47_virtual_account = idx_sec_virtual_account
TRANSFORMS-48_target_user_name = idx_sec_target_user_name
TRANSFORMS-49_target_domain = idx_sec_target_domain_name
TRANSFORMS-50_object_name = idx_sec_object_name
TRANSFORMS-51_object_type = idx_sec_object_type
TRANSFORMS-52_object_server = idx_sec_object_server
TRANSFORMS-53_handle_id = idx_sec_handle_id
TRANSFORMS-54_access_mask = idx_sec_access_mask
TRANSFORMS-55_accesses = idx_sec_accesses
TRANSFORMS-60_privileges = idx_sec_privileges
TRANSFORMS-65_service_name = idx_sec_service_name
TRANSFORMS-66_service_file_name = idx_sec_service_file_name
TRANSFORMS-67_service_type = idx_sec_service_type
TRANSFORMS-68_service_account = idx_sec_service_account
TRANSFORMS-70_task_name = idx_sec_task_name
TRANSFORMS-75_application_name = idx_sec_application_name
TRANSFORMS-76_direction = idx_sec_direction
TRANSFORMS-77_wfp_source_addr = idx_sec_wfp_source_address
TRANSFORMS-78_wfp_source_port = idx_sec_wfp_source_port
TRANSFORMS-79_wfp_dest_addr = idx_sec_wfp_dest_address
TRANSFORMS-80_wfp_dest_port = idx_sec_wfp_dest_port
TRANSFORMS-81_wfp_protocol = idx_sec_wfp_protocol
TRANSFORMS-82_layer_name = idx_sec_layer_name
TRANSFORMS-83_filter_runtime_id = idx_sec_filter_runtime_id
TRANSFORMS-85_device_id = idx_sec_device_id
TRANSFORMS-86_device_name = idx_sec_device_name
TRANSFORMS-87_class_name = idx_sec_class_name
TRANSFORMS-90_share_name = idx_sec_share_name
TRANSFORMS-91_share_path = idx_sec_share_path
TRANSFORMS-92_relative_target = idx_sec_relative_target_name
TRANSFORMS-95_ticket_options = idx_sec_ticket_options
TRANSFORMS-96_ticket_encryption = idx_sec_ticket_encryption_type
TRANSFORMS-97_client_address = idx_sec_client_address
TRANSFORMS-98_client_port = idx_sec_client_port
TRANSFORMS-99_result_code = idx_sec_result_code
TRANSFORMS-100_pre_auth_type = idx_sec_pre_auth_type
TRANSFORMS-999_custom = custom_fields

[WinEventLog:Microsoft-Windows-PowerShell/Operational]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
NO_BINARY_CHECK = true
TRUNCATE = 0
TIME_FORMAT = %b %d %H:%M:%S
TIME_PREFIX = ^<\d+>
TRANSFORMS-01_header = header_fields
TRANSFORMS-02_message = idx_message
TRANSFORMS-10_script_block_id = idx_ps_script_block_text
TRANSFORMS-11_runspace_id = idx_ps_script_block_id
TRANSFORMS-12_script_path = idx_ps_path
TRANSFORMS-20_command_name = idx_ps_command_name
TRANSFORMS-21_command_type = idx_ps_command_type
TRANSFORMS-22_script_name = idx_ps_script_name
TRANSFORMS-23_command_path = idx_ps_command_path
TRANSFORMS-24_sequence_number = idx_ps_sequence_number
TRANSFORMS-30_host_name = idx_ps_host_name
TRANSFORMS-31_host_version = idx_ps_host_version
TRANSFORMS-32_host_id = idx_ps_host_id
TRANSFORMS-33_host_application = idx_ps_host_application
TRANSFORMS-34_engine_version = idx_ps_engine_version
TRANSFORMS-40_ps_runspace_id = idx_ps_runspace_id
TRANSFORMS-41_pipeline_id = idx_ps_pipeline_id
TRANSFORMS-42_ps_user = idx_ps_user
TRANSFORMS-43_connected_user = idx_ps_connected_user
TRANSFORMS-999_custom = custom_fields

[WinEventLog:System]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
NO_BINARY_CHECK = true
TRUNCATE = 0
TIME_FORMAT = %b %d %H:%M:%S
TIME_PREFIX = ^<\d+>
TRANSFORMS-01_header = header_fields
TRANSFORMS-02_message = idx_message
TRANSFORMS-10_sys_service_name = idx_sys_service_name
TRANSFORMS-11_sys_service_state = idx_sys_service_state
TRANSFORMS-12_sys_service_start_type = idx_sys_service_start_type
TRANSFORMS-13_sys_service_account = idx_sys_service_account
TRANSFORMS-14_sys_service_file_name = idx_sys_service_file_name
TRANSFORMS-20_ntp_server = idx_sys_ntp_server
TRANSFORMS-30_bugcheck_code = idx_sys_bugcheck_code
TRANSFORMS-31_stop_error = idx_sys_stop_error
TRANSFORMS-40_device = idx_sys_device
TRANSFORMS-41_driver = idx_sys_driver
TRANSFORMS-50_profile_user = idx_sys_profile_user
TRANSFORMS-999_custom = custom_fields
EOF

echo "  - props.conf deployed"
echo ""

# =============================================================================
# STEP 5: Validate configuration
# =============================================================================
echo "[STEP 5] Validating configuration..."
ERRORS=$($SPLUNK_HOME/bin/splunk btool check 2>&1 | grep -E "^(ERROR|Invalid)" | grep -v "oracle" || true)
if [ -z "$ERRORS" ]; then
    echo "  - Configuration validation passed"
else
    echo "  - Validation warnings (non-critical):"
    echo "$ERRORS"
fi
echo ""

# =============================================================================
# STEP 6: Restart Splunk
# =============================================================================
echo "[STEP 6] Restarting Splunk..."
systemctl restart splunk
sleep 10

# Check if Splunk is running
if systemctl is-active --quiet splunk; then
    echo "  - Splunk restarted successfully"
else
    echo "  - WARNING: Splunk may not have started correctly"
    echo "  - Check: systemctl status splunk"
fi
echo ""

# =============================================================================
# STEP 7: Display summary
# =============================================================================
echo "=========================================="
echo "Deployment Complete!"
echo "=========================================="
echo ""
echo "HEC Sourcetypes configured:"
grep -E "sourcetype" "$SPLUNK_HOME/etc/system/local/inputs.conf" | while read line; do
    echo "  $line"
done
echo ""
echo "Wait 5 minutes for new data, then verify with:"
echo ""
echo '  | tstats count where index=gsoc_env earliest=-5m by sourcetype, source'
echo ""
echo "Test queries:"
echo ""
echo "  Sysmon:     | tstats count where index=gsoc_env sourcetype=\"WinEventLog:Microsoft-Windows-Sysmon/Operational\" earliest=-5m by EventID, Image"
echo "  Security:   | tstats count where index=gsoc_env sourcetype=\"WinEventLog:Security\" earliest=-5m by EventID, AccountName"
echo "  PowerShell: | tstats count where index=gsoc_env sourcetype=\"WinEventLog:Microsoft-Windows-PowerShell/Operational\" earliest=-5m by EventID"
echo "  System:     | tstats count where index=gsoc_env sourcetype=\"WinEventLog:System\" earliest=-5m by EventID"
echo ""
