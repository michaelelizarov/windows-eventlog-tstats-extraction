# Deployment Guide

This guide provides step-by-step instructions for deploying the Windows Event Log index-time field extraction configuration to your Splunk environment.

## Prerequisites

Before deployment, ensure you have root or administrative access to your Splunk Heavy Forwarder and Search Head servers. You should also have HEC (HTTP Event Collector) enabled on your Heavy Forwarder and the systemd service name for Splunk identified (commonly `splunk` or `Splunkd`).

## Quick Start

### Heavy Forwarder Deployment

Upload the deployment package to your Heavy Forwarder, extract it, navigate to the deployment directory, make the script executable, and run the Heavy Forwarder deployment script.

The script performs the following actions automatically. It backs up existing transforms.conf, props.conf, and inputs.conf files. It verifies and fixes HEC token sourcetype configurations. It deploys the new transforms.conf with 100+ field extraction rules. It deploys the new props.conf with all four sourcetype configurations. It validates the configuration using btool. Finally, it restarts Splunk.

### Search Head Deployment

On each Search Head, make the search head deployment script executable and run it.

The script deploys fields.conf with 120+ indexed field declarations and restarts Splunk.

## Manual Deployment

If you prefer to deploy manually or need to customize the deployment, follow these steps.

### Step 1: Configure HEC Tokens

Ensure your HEC tokens are configured with the correct sourcetypes in /opt/splunk/etc/system/local/inputs.conf. The sysmon_hec token should have sourcetype WinEventLog:Microsoft-Windows-Sysmon/Operational. The security_hec token should have sourcetype WinEventLog:Security. The powershell_hec token should have sourcetype WinEventLog:Microsoft-Windows-PowerShell/Operational. The system_hec token should have sourcetype WinEventLog:System.

### Step 2: Deploy Configuration Files

Copy transforms.conf and props.conf from the splunk directory to /opt/splunk/etc/system/local/ on your Heavy Forwarder. Copy fields.conf from the splunk directory to /opt/splunk/etc/system/local/ on all Search Heads.

### Step 3: Validate and Restart

Run the btool check command to validate the configuration. If validation passes, restart Splunk using systemctl restart splunk.

## Verification

After deployment, wait 5 minutes for new data to be ingested with the updated configuration. Run the following query to verify sourcetypes are correctly assigned.

The tstats query should show four sourcetypes: WinEventLog:Microsoft-Windows-PowerShell/Operational from http:powershell_hec, WinEventLog:Microsoft-Windows-Sysmon/Operational from http:sysmon_hec, WinEventLog:Security from http:security_hec, and WinEventLog:System from http:system_hec.

## Test Queries

### Sysmon Process Creation

Query Sysmon EventID 1 events using tstats to retrieve counts by Image and User, along with the latest CommandLine and ParentImage values.

### Security Failed Logons

Query Security EventID 4625 events using tstats to retrieve counts by AccountName and SourceNetworkAddress, along with the latest FailureReason.

### Security Process Creation

Query Security EventID 4688 events using tstats to retrieve counts by NewProcessName and AccountName, along with the latest ProcessCommandLine.

### PowerShell Commands

Query PowerShell EventID 4103 events using tstats to retrieve counts by CommandName and PSUser.

### System Services

Query System log events using tstats to retrieve counts by EventID and SysServiceName.

## Troubleshooting

### Events Arriving with Wrong Sourcetype

If events are arriving with the generic WinEventLog sourcetype instead of the specific sourcetype, check for conflicting Technology Add-ons in /opt/splunk/etc/apps/ that may be overriding sourcetype settings. Common conflicting TAs include Splunk_TA_windows, Splunk_TA_microsoft_sysmon, and similar Windows-related add-ons. Either remove conflicting TAs or ensure their configurations do not override your HEC token sourcetype settings.

### Configuration Not Loading

Use btool to verify your configuration is being read correctly. Run btool transforms list with the debug flag and grep for your transform names. Run btool props list with the debug flag and grep for your sourcetype names. The output shows which configuration file each setting comes from, helping identify conflicts.

### Fields Not Appearing in tstats

Ensure fields.conf is deployed to all Search Heads. Verify the fields are declared with INDEXED = true. Remember that index-time extraction only applies to newly ingested events, not historical data.

## Rollback

If you need to restore the previous configuration, the deployment scripts create timestamped backups. Locate the backup files in /opt/splunk/etc/system/local/ with the .bak extension followed by a timestamp. Copy the appropriate backup files back to their original names and restart Splunk.
