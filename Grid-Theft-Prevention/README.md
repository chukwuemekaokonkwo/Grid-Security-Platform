# Smart Grid Integrity Monitor

A decentralized platform for real-time energy consumption monitoring and fraud prevention on the Stacks blockchain.

## Overview

The Smart Grid Integrity Monitor is a smart contract that enables utility companies to register smart meters, track consumption patterns, automatically detect anomalies through deviation analysis, and enforce financial penalties for suspicious activity. All actions are recorded on-chain for complete transparency and regulatory compliance, providing an immutable audit trail for investigations.

## Key Features

### Device Management
- Register smart meters with owner information and installation location
- Enable and disable devices for monitoring
- Track total readings and consumption history
- Maintain device ownership records

### Consumption Monitoring
- Record energy consumption readings in kilowatt-hours (kWh)
- Automatic baseline establishment from initial readings
- Time-stamped records with block height tracking
- Historical data storage for forensic analysis

### Automated Fraud Detection
- Real-time deviation analysis comparing current to baseline consumption
- Three-tier risk classification system:
  - Low Risk: 150-199% of baseline consumption
  - Medium Risk: 200-299% of baseline consumption
  - High Risk: 300%+ of baseline consumption
- Automatic investigation case creation for anomalies
- Anomaly counter per device

### Financial Enforcement
- Automatic penalty assessment based on violation severity:
  - Minor Violation (Low Risk): 1,000,000 microSTX
  - Moderate Violation (Medium Risk): 5,000,000 microSTX
  - Severe Violation (High Risk): 10,000,000 microSTX
- Investigation resolution with penalty collection
- Contract treasury for accumulated penalties
- Administrative withdrawal capability

### Access Control
- Contract administrator with full system privileges
- Authorized utility operators for reading submission
- Device owner verification
- Principal validation to prevent zero-address usage

## Technical Specifications

### Error Codes

- **ERR-UNAUTHORIZED-ACCESS (100)**: Caller lacks required permissions
- **ERR-RESOURCE-NOT-FOUND (101)**: Device or investigation does not exist
- **ERR-DUPLICATE-ENTRY (102)**: Resource already exists
- **ERR-INVALID-PARAMETERS (103)**: Input validation failed
- **ERR-INSUFFICIENT-FUNDS (104)**: Treasury balance too low for withdrawal
- **ERR-OPERATION-FORBIDDEN (105)**: Operation not allowed in current state
- **ERR-DEVICE-DISABLED (106)**: Device is inactive
- **ERR-CASE-ALREADY-RESOLVED (107)**: Investigation already closed
- **ERR-INVALID-WALLET-ADDRESS (108)**: Principal address is invalid
- **ERR-OWNERSHIP-VERIFICATION-FAILED (109)**: Owner verification failed

### System Limits

- Maximum physical address length: 100 characters
- Minimum energy consumption: 1 kWh
- Maximum device identifier: 999,999
- Maximum investigation identifier: 999,999
- Maximum consumption value: 999,999,999 kWh

## Public Functions

### Administrative Functions

#### grant-operator-authorization
```clarity
(grant-operator-authorization (operator-wallet principal))
```
Grants system access to a utility operator. Administrator only.

#### revoke-operator-authorization
```clarity
(revoke-operator-authorization (operator-wallet principal))
```
Revokes operator access. Administrator only.

#### register-new-device
```clarity
(register-new-device (owner-wallet principal) (installation-address (string-ascii 100)))
```
Registers a new smart meter device. Returns the assigned device ID. Administrator only.

#### enable-monitoring-device
```clarity
(enable-monitoring-device (device-id uint))
```
Re-enables a previously disabled device. Administrator only.

#### withdraw-treasury-funds
```clarity
(withdraw-treasury-funds (withdrawal-amount uint))
```
Withdraws accumulated penalties from the contract treasury. Administrator only.

### Operator Functions

#### record-consumption-reading
```clarity
(record-consumption-reading (device-id uint) (measured-kwh uint))
```
Records a new energy consumption reading. Automatically detects anomalies and creates investigations if needed. Returns reading status and investigation details if anomaly detected. Administrator or authorized operator only.

### Device Owner Functions

#### disable-monitoring-device
```clarity
(disable-monitoring-device (device-id uint))
```
Disables a device to prevent further readings. Administrator or device owner only.

### Public Payment Functions

#### resolve-fraud-investigation
```clarity
(resolve-fraud-investigation (investigation-id uint))
```
Resolves an open investigation by paying the assessed penalty. Transfers STX from caller to contract treasury.

## Read-Only Functions

### query-device-information
```clarity
(query-device-information (device-id uint))
```
Returns complete device record including owner, location, consumption statistics, and status.

### query-consumption-record
```clarity
(query-consumption-record (device-id uint) (reading-number uint))
```
Retrieves a specific historical consumption reading.

### query-investigation-details
```clarity
(query-investigation-details (investigation-id uint))
```
Returns investigation case details including severity, penalty amount, and resolution status.

### query-system-statistics
```clarity
(query-system-statistics)
```
Returns aggregate statistics:
- Total active devices
- Accumulated penalties
- Current treasury balance
- Next device ID
- Next investigation ID

### verify-operator-authorization
```clarity
(verify-operator-authorization (operator-wallet principal))
```
Checks whether a principal has operator privileges.

### query-owner-device-count
```clarity
(query-owner-device-count (owner-wallet principal))
```
Returns the total number of devices owned by a principal.

### calculate-device-anomaly-score
```clarity
(calculate-device-anomaly-score (device-id uint))
```
Calculates current deviation percentage based on latest reading versus baseline.

### confirm-device-ownership
```clarity
(confirm-device-ownership (device-id uint) (claimed-owner principal))
```
Verifies that a principal owns a specific device.

## Data Structures

### Smart Device Registry
Stores device configuration and current state:
- Property owner principal
- Installation location
- Expected consumption baseline
- Latest consumption reading
- Last reading block height
- Total readings count
- Active/inactive status
- Detected anomalies count

### Energy Consumption Records
Time-series storage of readings:
- Measured consumption in kWh
- Measurement block height
- Reading timestamp
- Baseline deviation percentage

### Fraud Investigation Registry
Investigation case tracking:
- Implicated device ID
- Case opened block height
- Violation severity classification
- Assessed penalty amount
- Resolution status
- Resolution block height

### Utility Operator Permissions
Access control mapping:
- Operator wallet principal
- System access flag

### Property Owner Device Registry
Ownership tracking:
- Owner wallet principal
- Owned devices count

## Usage Examples

### Initial Setup

1. Deploy the contract (deployer becomes administrator)
2. Grant operator authorization to utility company wallets
3. Register smart meters for properties

### Normal Operation

1. Authorized operators submit consumption readings regularly
2. System automatically calculates deviation from baseline
3. Anomalies trigger investigation case creation
4. Property owners or responsible parties resolve investigations by paying penalties
5. Administrator withdraws funds periodically for regulatory use

### Monitoring and Auditing

1. Query system statistics for overview
2. Retrieve device information for specific meters
3. Review historical consumption records
4. Audit investigation details and resolutions
5. Verify operator authorizations
6. Confirm device ownership for compliance

## Security Considerations

- Only the contract administrator can register devices and manage operators
- Consumption readings require operator authorization
- Device owners can disable their own devices
- Principal validation prevents zero-address exploitation
- Investigation penalties are collected before resolution
- Treasury withdrawals are restricted to administrator
- All actions are permanently recorded on-chain

## Compliance and Transparency

- Immutable audit trail for all device registrations
- Complete consumption history for regulatory review
- Transparent penalty assessment based on predefined thresholds
- On-chain investigation records for dispute resolution
- Public read-only functions for third-party verification

## Integration Guidelines

### For Utility Companies

1. Request operator authorization from contract administrator
2. Implement secure reading submission process
3. Monitor anomaly detection alerts
4. Coordinate with property owners on investigation resolution
5. Maintain off-chain records synchronized with on-chain data

### For Property Owners

1. Verify device registration details
2. Monitor consumption readings and anomaly scores
3. Disable devices if unauthorized or malfunctioning
4. Resolve investigations promptly to avoid escalation
5. Maintain sufficient STX balance for potential penalties

### For Regulators and Auditors

1. Use read-only functions to query system state
2. Verify investigation resolution compliance
3. Audit treasury balance and withdrawals
4. Review consumption patterns for regional analysis
5. Validate operator authorization records