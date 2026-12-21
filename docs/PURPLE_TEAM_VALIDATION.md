# Purple Team Sandbox Validation

These checks are **non-destructive and sandbox-only**. Run them only in an isolated lab tenant or test host for which you have explicit written authorization. Never run them against production endpoints or tenants.

## 1. Windows Endpoint NRT Validation (PowerShell)

### `KV-PE-056` - Scheduled Task in User Directory

Creates a harmless test task echoing a timestamp and immediately removes it.

```powershell
# Creates a harmless test task echoing a timestamp, then immediately removes it
$taskName = "KV_Validation_Test_PE056"
schtasks.exe /create /tn $taskName /tr "cmd.exe /c echo KV-PE-056-TEST > %TEMP%\kv_test.txt" /sc ONCE /st 23:59 /f
Start-Sleep -Seconds 5
schtasks.exe /delete /tn $taskName /f
Remove-Item "$env:TEMP\kv_test.txt" -ErrorAction SilentlyContinue
```

## 2. Linux and macOS Endpoint NRT Validation (Bash)

### `KV-IA-079` - macOS Quarantine Attribute Removal

```bash
# Creates a dummy text file in /tmp, sets a test attribute, strips it, and cleans up
touch /tmp/kv_ia_079_test.txt
xattr -w com.apple.quarantine "0081;00000000;Safari;" /tmp/kv_ia_079_test.txt
xattr -d com.apple.quarantine /tmp/kv_ia_079_test.txt
rm -f /tmp/kv_ia_079_test.txt
```

### `KV-IA-080` - Linux Curl Pipe to Shell (Benign Local Loop)

```bash
# Pipes a harmless echo via curl data URI into bash to test NRT process telemetry
curl -s "data:text/plain,echo%20KV-IA-080-TEST" | bash
```

## 3. Cloud Identity and Azure Validation (Azure CLI)

### `KV-IA-001` - Device Code Authentication Telemetry

```bash
# Triggers a standard Entra ID device code flow against a lab test account
az login --use-device-code --allow-no-subscriptions
az logout
```

### `KV-PE-001` - Application Secret Addition (Lab App Registration)

```bash
# Adds a short-lived test credential to a dedicated lab app and removes it
APP_ID="<LAB_TEST_APP_ID>"
az ad app credential reset --id "$APP_ID" --append --display-name "kv-pe-001-test" --years 1
```

Remove the generated lab credential after validation using the Azure portal or `az ad app credential delete`. Never use a production application ID.

## 4. Verification Checklist

1. Wait 2-5 minutes for NRT rules (`m365`) or 15-20 minutes for Scheduled rules (`sentinel`).
2. Confirm the alert fires with the expected `entity_mappings` (`Account`, `Host`, `IP`).
3. Confirm cleanup commands removed all temporary test artifacts.
4. Record the observed event, rule ID, timestamp, tenant/host, and cleanup confirmation in the test log.
5. If an alert does not fire, verify connector ingestion first, then rule status (`production`), schedule window, and watchlist exclusions.
